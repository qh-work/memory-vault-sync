"""Exercise the offline updater with the release packager's inert ZIP fixtures."""

import hashlib
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    import package
    import upgrade


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def binary(target):
    return "vault.exe" if target.startswith("windows-") else "vault"


class Upgrades(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.directory = self.root / "bin"
        self.host = upgrade.host()
        self.exe = self.directory / binary(self.host)

    def fixture(self, number, *, target=None, program=None, guide="README.md", content=b"inert guide"):
        target = target or self.host
        zip_path = self.root / f"memory-vault-v2.0.0-alpha.{number}-{target}.zip"
        program = program if program is not None else f"inert {number}".encode()
        with zipfile.ZipFile(zip_path, "w") as archive:
            package.entry(archive, f"{zip_path.stem}/{binary(target)}", program, True)
            if isinstance(guide, zipfile.ZipInfo):
                archive.writestr(guide, content, compress_type=zipfile.ZIP_DEFLATED)
            else:
                package.entry(archive, f"{zip_path.stem}/{guide}", content)
        return zip_path

    def install(self, path, number, directory=None):
        return upgrade.install(path, digest(path), f"2.0.0-alpha.{number}", directory or self.directory)

    def cli(self, path, number, expected=None, *, bootstrap=()):
        return subprocess.run([sys.executable, "-I", "-B", *bootstrap, str(SCRIPTS / "upgrade.py"), str(path),
                               "--dir", str(self.directory), "--sha256", expected or digest(path),
                               "--version", f"v2.0.0-alpha.{number}"],
                              capture_output=True, text=True, timeout=20, cwd=self.root)

    def test_cli_install_upgrade_and_repeat_without_opening_a_profile(self):
        one, two = self.fixture(1), self.fixture(2)
        for path, version, status in ((one, 1, "installed"), (two, 2, "upgraded"), (two, 2, "unchanged")):
            result = self.cli(path, version, digest(path).upper())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(status, result.stdout)
            self.assertEqual(self.exe.read_bytes(), f"inert {version}".encode())
        self.assertEqual({p.name for p in self.directory.iterdir()},
                         {self.exe.name, ".vault-installed", ".vault-upgrade.lock"})
        if os.name != "nt":
            for p in (self.directory, *self.directory.iterdir()):
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o700 if p in (self.directory, self.exe) else 0o600)

    def test_all_published_targets(self):
        for system, label in (("win32", "windows"), ("linux", "linux"), ("darwin", "darwin")):
            for machine, arch in (("AMD64", "amd64"), ("arm64", "arm64")):
                target = f"{label}-{arch}"
                with (self.subTest(target=target), patch.object(sys, "platform", system),
                      patch.object(upgrade.platform, "machine", return_value=machine)):
                    self.assertEqual(upgrade.host(), target)
                    path = self.fixture(1, target=target)
                    self.install(path, 1, self.root / target)
                    self.assertEqual((self.root / target / binary(target)).read_bytes(), b"inert 1")
        with patch.object(upgrade.platform, "machine", return_value="unknown"), self.assertRaises(ValueError):
            upgrade.host()

    def test_pins_and_platform_required_before_writes(self):
        one = self.fixture(1)
        with patch.object(upgrade.zipfile, "ZipFile", side_effect=AssertionError("unverified ZIP opened")):
            for pin in ("", "0" * 64, digest(one)[:-1]):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    upgrade.install(one, pin, "2.0.0-alpha.1", self.directory)
        for version in ("latest", "1.0.0-alpha.1", "2.0.0-alpha.01", "2.0.0-alpha.2"):
            with self.assertRaises(ValueError):
                upgrade.install(one, digest(one), version, self.directory)
        other = next(target for target in package.PLATFORMS if target != self.host)
        wrong = self.fixture(1, target=other)
        with self.assertRaisesRegex(ValueError, "host platform"):
            self.install(wrong, 1)
        wrong.replace(one)
        with self.assertRaisesRegex(ValueError, "executable"):
            self.install(one, 1)
        self.assertFalse(self.directory.exists())

    def test_no_downgrade_repack_or_changed_install(self):
        two = self.fixture(2)
        self.install(two, 2)
        for change in ({"content": b"changed"}, {"program": b"different"}):
            with self.assertRaisesRegex(ValueError, "conflicting"):
                self.install(self.fixture(2, **change), 2)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.install(self.fixture(3, program=b"inert 2"), 3)
        self.assertEqual(self.install(self.fixture(10), 10), "upgraded")
        with self.assertRaisesRegex(ValueError, "downgrade"):
            self.install(two, 2)
        self.assertEqual(self.exe.read_bytes(), b"inert 10")
        self.exe.write_bytes(b"unknown")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.install(self.fixture(11), 11)
        self.assertEqual(self.exe.read_bytes(), b"unknown")
        self.exe.unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.install(two, 2)

    def test_unmanaged_executable_and_unknown_state_are_preserved(self):
        self.directory.mkdir(mode=0o700)
        self.exe.write_bytes(b"unknown")
        one = self.fixture(1)
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            self.install(one, 1)
        state = self.directory / ".vault-installed"
        state.write_bytes(b"unrecognized")
        state.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "receipt"):
            self.install(one, 1)
        self.assertEqual(state.read_bytes(), b"unrecognized")
        self.assertEqual(self.exe.read_bytes(), b"unknown")

    def test_bad_zip_paths_links_and_resource_limits(self):
        one = self.fixture(1)
        link = zipfile.ZipInfo(one.stem + "/link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o644) << 16
        # ZipInfo normalizes backslashes on Windows during construction.
        backslash = zipfile.ZipInfo(one.stem + "/a/unsafe")
        backslash.filename = one.stem + r"/a\unsafe"
        backslash.create_system = 3
        backslash.external_attr = (stat.S_IFREG | 0o644) << 16
        for guide in ("../outside", "a/../../outside", "C:/drive", backslash, self.exe.name.upper(), link):
            with self.subTest(name=guide), self.assertRaisesRegex(ValueError, "entry"):
                self.install(self.fixture(1, guide=guide), 1)
        with patch.object(upgrade, "LIMIT", 1024):
            with self.assertRaisesRegex(ValueError, "entry"):
                self.install(self.fixture(1, program=b"a" * 1025), 1)
            one.write_bytes(b"0" * 1025)
            with self.assertRaisesRegex(ValueError, "bounded"):
                self.install(one, 1)
        one.write_bytes(b"broken")
        with self.assertRaisesRegex(ValueError, "ZIP"):
            self.install(one, 1)
        self.assertFalse(self.directory.exists())
        self.assertFalse((self.root / "outside").exists())

    @unittest.skipIf(os.name == "nt", "POSIX permissions and unprivileged symlinks")
    def test_private_directory_and_no_link_following(self):
        self.directory.mkdir(mode=0o700)
        self.directory.chmod(0o755)
        one = self.fixture(1)
        with self.assertRaisesRegex(ValueError, "owner-only"):
            self.install(one, 1)
        self.directory.chmod(0o700)
        alias = self.root / "alias"
        alias.symlink_to(self.directory, target_is_directory=True)
        for path in (alias, alias / "child"):
            with self.assertRaisesRegex(ValueError, "links"):
                self.install(one, 1, path)
        for name in (self.exe.name, ".vault-installed", ".vault-upgrade.lock", ".vault-incoming"):
            path = self.directory / name
            path.unlink(missing_ok=True)
            path.symlink_to(self.root / "missing")
            with self.assertRaisesRegex(ValueError, "links"):
                self.install(one, 1)
            path.unlink()
        os.link(one, self.root / "alias.zip")
        with self.assertRaisesRegex(ValueError, "one link"):
            self.install(one, 1)
        self.assertFalse((self.root / "missing").exists())

    def test_process_exclusion_and_failed_pin_keep_current(self):
        self.install(self.fixture(1), 1)
        two = self.fixture(2)
        with upgrade.locked(self.directory):
            busy = self.cli(two, 2)
        self.assertNotEqual(busy.returncode, 0)
        self.assertIn("in progress", busy.stderr)
        self.assertNotEqual(self.cli(two, 2, "0" * 64).returncode, 0)
        self.assertEqual(self.exe.read_bytes(), b"inert 1")
        self.assertEqual(self.install(two, 2), "upgraded")

    @unittest.skipIf(os.name == "nt", "Windows publishes with a no-replace rename")
    def test_interrupted_first_link_and_lock_recovery(self):
        one, two = self.fixture(1), self.fixture(2)
        # Kill only the disposable installer after its no-replace publication.
        # Normal exception unwinding would clean up the second link.
        bootstrap = """
import os, runpy, sys
link = os.link
def interrupt(*args):
    link(*args)
    os._exit(42)
os.link = interrupt
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        result = self.cli(two, 2, bootstrap=("-c", bootstrap))
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(self.exe.stat().st_nlink, 2)
        stage, = self.directory.glob(".vault-stage-*")
        unrelated = self.directory / ".vault-stage-unrelated"
        stage.rename(unrelated)
        with self.assertRaisesRegex(ValueError, "unexpected link"):
            self.install(two, 2)
        self.assertTrue(unrelated.samefile(self.exe))
        unrelated.rename(stage)
        self.exe.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.install(two, 2)
        self.assertTrue(stage.samefile(self.exe))
        self.exe.write_bytes(b"inert 2")
        with self.assertRaisesRegex(ValueError, "downgrade"):
            self.install(one, 1)
        self.assertEqual(self.install(two, 2), "unchanged")
        self.assertEqual(self.exe.stat().st_nlink, 1)
        self.assertFalse(stage.exists())
        self.assertFalse((self.directory / ".vault-incoming").exists())

    def test_never_clobber_a_late_arrival(self):
        one, two = self.fixture(1), self.fixture(2)
        replace = os.replace

        def collision(source, dest):
            replace(source, dest)
            if dest.name == ".vault-incoming":
                self.exe.write_bytes(b"unknown")

        with patch.object(upgrade.os, "replace", side_effect=collision), self.assertRaises(FileExistsError):
            self.install(one, 1)
        self.assertEqual(self.exe.read_bytes(), b"unknown")
        self.assertFalse((self.directory / ".vault-incoming").exists())
        self.exe.unlink()
        self.install(one, 1)
        with patch.object(upgrade.os, "replace", side_effect=collision), self.assertRaisesRegex(ValueError, "changed"):
            self.install(two, 2)
        self.assertEqual(self.exe.read_bytes(), b"unknown")

    def test_atomic_swap_failure_then_recovery_after_commit(self):
        one, two = self.fixture(1), self.fixture(2)
        self.install(one, 1)
        replace = os.replace

        def fail_on_target(source, dest):
            if dest == blocked:
                raise PermissionError("busy file")
            replace(source, dest)

        for blocked in (self.directory / ".vault-incoming", self.exe):
            with patch.object(upgrade.os, "replace", side_effect=fail_on_target), self.assertRaises(PermissionError):
                self.install(two, 2)
            self.assertEqual(self.exe.read_bytes(), b"inert 1")
            self.assertEqual(self.install(one, 1), "unchanged")
            self.assertFalse(list(self.directory.glob(".vault-stage-*")))
        blocked = self.directory / ".vault-installed"
        with patch.object(upgrade.os, "replace", side_effect=fail_on_target):
            self.assertEqual(self.install(two, 2), "upgraded")
        self.assertEqual(self.exe.read_bytes(), b"inert 2")
        self.assertEqual(self.install(two, 2), "unchanged")
        self.assertFalse((self.directory / ".vault-incoming").exists())
        with self.assertRaisesRegex(ValueError, "downgrade"):
            self.install(one, 1)
