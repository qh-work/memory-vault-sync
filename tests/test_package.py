"""Offline distribution checks with inert per-platform bytes in place of Go builds."""

import io
import json
import posixpath
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "scripts"), *sys.path]):
    import package
    import registry

COMMIT = "ab" * 20


def build_fixture(out, *options):
    def run(args, **kwargs):
        if args == ["go", "mod", "verify"]:
            return
        if args[:2] != ["go", "build"]:
            raise AssertionError(args)
        env = kwargs["env"]
        Path(args[args.index("-o") + 1]).write_bytes((env["GOOS"] + "-" + env["GOARCH"]).encode())

    responses = {("git", "status", "--porcelain"): "", ("git", "rev-parse", "HEAD"): COMMIT,
                 ("go", "env", "GOVERSION"): package.GO}
    with (patch.object(package, "command", side_effect=lambda *args: responses[args]),
          patch.object(package.subprocess, "run", side_effect=run),
          patch.object(sys, "argv", ["package.py", "--out", str(out), *options]),
          redirect_stdout(io.StringIO())):
        package.main()


class Packages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.full = Path(tmp.name) / "release"
        build_fixture(cls.full, "--release")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "assets"
        shutil.copytree(self.full, self.out)
        self.meta = json.loads((self.out / "manifest.json").read_bytes())

    def verify(self, *options):
        args = ["package.py", "--verify-only", "--out", str(self.out), "--expect-commit", COMMIT]
        with (patch.object(sys, "argv", args + list(options)), redirect_stdout(io.StringIO()),
              patch.object(package.subprocess, "run", side_effect=AssertionError("offline check"))):
            package.main()

    def rehash(self):
        # Recompute the outer checksums so that tests reach the structural checks.
        names = ["manifest.json"]
        for pair in self.meta["archives"]:
            for item in (pair, pair["mcpb"]):
                data = (self.out / item["file"]).read_bytes()
                item.update(size=len(data), sha256=package.digest(data))
                names.append(item["file"])
        (self.out / "manifest.json").write_bytes(json.dumps(self.meta).encode())
        if (self.out / "Start.html").exists():
            names.append("Start.html")
        sums = "".join(f"{package.digest((self.out / n).read_bytes())}  {n}\n" for n in names)
        (self.out / "SHA256SUMS").write_bytes(sums.encode())

    def test_full_release_and_minimal_permissions(self):
        self.verify("--release")
        self.assertEqual(len(list(self.out.iterdir())), 15)
        self.assertEqual(len(self.meta["archives"]), 6)
        self.assertEqual(self.meta["version"], package.version())
        for pair in self.meta["archives"]:
            target = pair["platform"]
            with zipfile.ZipFile(self.out / pair["mcpb"]["file"]) as archive:
                info = json.loads(archive.read("manifest.json"))
                binary = "server/vault.exe" if target.startswith("windows-") else "server/vault"
                self.assertEqual(archive.read(binary), target.encode())
                self.assertEqual(info["manifest_version"], "0.3")
                self.assertEqual(info["version"], package.version()[1:])
                os_name = target.split("-")[0]
                self.assertEqual(info["compatibility"]["platforms"], ["win32" if os_name == "windows" else os_name])
                self.assertEqual(info["server"]["mcp_config"],
                                 {"command": "${__dirname}/" + binary,
                                  "args": ["mcp", "--profile", "mcpb-notes", "--notes"]})
                self.assertEqual([t["name"] for t in info["tools"]], ["recall", "remember"])

    def test_local_chooser_against_trusted_fixture(self):
        if not shutil.which("node"):
            self.skipTest("Node 24 is needed for the offline form checks")
        # Only execute the template built above from this checkout. Verification
        # of downloaded archives must never execute a downloaded script.
        subprocess.run(["node", str(package.ROOT / "tests" / "start.mjs"),
                        str(self.out / "Start.html"), str(self.out)], check=True, timeout=30)

    def test_reject_altered_page_even_with_rehashed_checksum(self):
        page = self.out / "Start.html"
        page.write_bytes(page.read_bytes().replace(b"connect-src 'none'", b"connect-src *"))
        self.rehash()
        with self.assertRaisesRegex(ValueError, "installer page"):
            self.verify("--release")
        with self.assertRaisesRegex(ValueError, "invalid installer page"):
            package.start_page(package.version(), [{"file": "</script>"}])

    def test_registry_record_uses_verified_bundles(self):
        with redirect_stderr(io.StringIO()), patch.object(
                package.subprocess, "run", side_effect=AssertionError("offline check")):
            record = registry.from_release(self.out, COMMIT)
            with self.assertRaisesRegex(ValueError, "commit"):
                registry.from_release(self.out, "cd" * 20)
        bundles = record["packages"]
        self.assertEqual(len(bundles), 6)
        for pair, item in zip(self.meta["archives"], bundles, strict=True):
            path = self.out / pair["mcpb"]["file"]
            self.assertEqual(item["fileSha256"], package.digest(path.read_bytes()))
            self.assertEqual(item["identifier"], f"{registry.REPO}/releases/download/{package.version()}/{path.name}")
            self.assertEqual(item["transport"], {"type": "stdio"})
            self.assertEqual(item["registryType"], "mcpb")
        self.meta["archives"].pop()
        self.rehash()
        with redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, "six"):
            registry.from_release(self.out, COMMIT)

    def test_published_discovery_matches_install_guide(self):
        record = json.loads((package.ROOT / "server.json").read_bytes())
        tag = "v" + record["version"]
        urls = [row["identifier"] for row in record["packages"]]
        hashes = {t: p["fileSha256"] for t, p in zip(package.PLATFORMS, record["packages"], strict=True)}
        self.assertEqual(record, registry.document(tag, hashes))
        self.assertEqual(len(set(hashes.values())), 6)
        guide = (package.ROOT / "docs/QUICKSTART.md").read_text(encoding="utf-8")
        discovery = json.loads((package.ROOT / ".well-known/agent-memory.json").read_bytes())["mcpb_notes"]
        self.assertIn(discovery["registry"], guide)
        self.assertTrue(discovery["registry"].endswith("/" + record["name"].replace("/", "%2F") +
                                                       "/versions/" + record["version"]))
        for target, url in zip(package.PLATFORMS, urls, strict=True):
            self.assertIn(f"[`{target}`]({url})", guide)
            manifest = json.loads(package.mcpb_manifest(tag, target))
            self.assertEqual(discovery["args"], manifest["server"]["mcp_config"]["args"])
            self.assertEqual(discovery["tools"], [t["name"] for t in manifest["tools"]])
        self.assertIs(discovery["network"], False)
        self.assertIs(discovery["persistent"], True)
        self.assertIs(discovery["shared_within_system_home"], True)

    def test_offline_guides_and_discovery(self):
        path = self.out / self.meta["archives"][0]["file"]
        with zipfile.ZipFile(path) as archive:
            root = path.stem + "/"
            discovery = json.loads(archive.read(root + ".well-known/agent-memory.json"))
            self.assertEqual(discovery["version"], package.version()[1:])
            self.assertEqual(discovery["release"], "https://github.com/qh-work/memory-vault-sync/releases/tag/" +
                             package.version())
            for relative in discovery["documentation"].values():
                self.assertIn(root + posixpath.normpath(".well-known/" + relative), archive.namelist())
            self.assertEqual(discovery["documentation"]["skill"], "../skills/memory-vault/SKILL.md")
            skill = archive.read(root + "skills/memory-vault/SKILL.md").decode("utf-8")
            self.assertTrue(skill.startswith("---\nname: memory-vault\n"))
            for tool in discovery["agent"]["default_tools"] + discovery["agent"]["optional_tools"]:
                self.assertIn(f"`{tool}`", skill)
            for name in ("examples/README.md", "examples/fields.py", "examples/relay.py", "examples/two_relay.py",
                         "examples/answer.py", "examples/a2a_answer.py", "examples/agreement.py", "examples/check_sources.py",
                         "docs/evidence/route-trials.json", "CONTRIBUTING.md"):
                self.assertIn(root + name, archive.namelist())

    def test_development_subset_is_not_a_release(self):
        self.meta["archives"] = self.meta["archives"][:1]
        self.rehash()
        with self.assertRaisesRegex(ValueError, "all six"):
            self.verify("--release")
        (self.out / "Start.html").unlink()
        self.rehash()
        self.verify()
        self.out = self.out.parent / "single"
        build_fixture(self.out, "--platform", "linux-amd64")
        self.assertFalse((self.out / "Start.html").exists())
        self.verify()
        with self.assertRaisesRegex(ValueError, "exactly six"):
            self.verify("--release")

    def test_release_commit_version_and_filenames(self):
        for field, value in (("version", "v0.0.0"), ("commit", "cd" * 20)):
            with self.subTest(field=field), patch.dict(self.meta, {field: value}):
                self.rehash()
                with self.assertRaisesRegex(ValueError, field):
                    self.verify("--release")
        self.rehash()
        extra = self.out / "unexpected.txt"
        extra.write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "exactly six"):
            self.verify("--release")
        extra.unlink()
        (self.out / self.meta["archives"][0]["file"]).rename(self.out / "renamed.zip")
        with self.assertRaisesRegex(ValueError, "exactly six"):
            self.verify("--release")

    def test_changed_guide_and_mcpb_preset_are_rejected(self):
        pair = self.meta["archives"][0]
        for item, member, error in ((pair, "/docs/OPERATIONS.md", "release source"),
                                    (pair["mcpb"], "manifest.json", "tools or permissions")):
            with self.subTest(member=member):
                path = self.out / item["file"]
                original = path.read_bytes()
                with zipfile.ZipFile(io.BytesIO(original)) as src, zipfile.ZipFile(path, "w") as dst:
                    for info in src.infolist():
                        data = src.read(info)
                        if info.filename.endswith(member):
                            data = data.replace(b"--notes", b"--network")
                        dst.writestr(info, data)
                self.rehash()
                with self.assertRaisesRegex(ValueError, error):
                    self.verify("--release")
                path.write_bytes(original)
