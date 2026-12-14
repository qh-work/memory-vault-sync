package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestCapabilitiesBeforeProfile(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	var out bytes.Buffer
	if err := run(t.Context(), []string{"capabilities"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(out.Bytes(), &c); err != nil || c["version"] != p.Version || c["protocol"] != p.ALPN {
		t.Fatal("capability probe failed")
	}
	if c["work"].(map[string]any)["auto_execute"] != false || c["session"].(map[string]any)["network"] != false ||
		c["security"].(map[string]any)["automatic_downgrade"] != false || out.Len() > 1024 {
		t.Fatal("invalid default policy or an oversized probe")
	}
	if err := run(t.Context(), []string{"capabilities", "--profile", "user"}, nil, &out); err != p.ErrInvalid {
		t.Fatal("capability probe accepted profile flags")
	}
}

func TestCLIConsentAndPaths(t *testing.T) {
	dir := t.TempDir()
	base := []string{"--state", filepath.Join(dir, "data"), "--key-file", filepath.Join(dir, "keys", "vault.key")}
	for _, tc := range []struct {
		mode string
		args []string
	}{
		{"mcp", []string{"--admin"}}, {"serve", nil}, {"run", []string{"--router"}},
		{"run", []string{"--directory", "100"}}, {"run", []string{"--route-every", "10m"}},
		{"run", []string{"--sync-every", "5m"}}, {"run", []string{"--network", "--sync-every", "1s"}},
		{"run", []string{"--announce-every", "1h"}}, {"run", []string{"--network", "--announce-every", "1s"}},
		{"run", []string{"--listen", "0.0.0.0:0"}}, {"run", []string{"--scope", "unknown"}},
		{"run", []string{"--scope", "internet", "--advertise", "127.0.0.1:7777"}},
		{"backup", nil}, {"restore", nil}, {"eval", nil},
	} {
		if _, err := parse(tc.mode, append(base, tc.args...)); err == nil {
			t.Fatalf("allowed %s %+v", tc.mode, tc.args)
		}
	}
	if _, err := parse("init", []string{"--state", dir, "--key-file", filepath.Join(dir, "inside.key")}); err == nil {
		t.Fatal("key stored with data")
	}
	if _, err := parse("serve", append(base, "--listen", "127.0.0.1:0", "--directory", "1024", "--router", "--route-every", "30m")); err != nil {
		t.Fatal(err)
	}
}

func TestCLIBackupAndRestore(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "keys", "master.key")
	source := filepath.Join(dir, "primary")
	recovered := filepath.Join(dir, "restored")
	backup := filepath.Join(dir, "snapshots", "fixture.vault")
	invoke := func(mode, state string, fail bool, data string, extra ...string) map[string]any {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{mode, "--state", state, "--key-file", key}, extra...)
		err := run(t.Context(), args, strings.NewReader(data), &out)
		if fail {
			if err == nil || out.Len() != 0 {
				t.Fatal("unexpected success or leaked diagnostic")
			}
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		var r map[string]any
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	id := invoke("init", source, false, "")["id"].(string)
	if !p.ValidID(id) {
		t.Fatal("bad public ID")
	}
	invoke("init", source, true, "")
	invoke("run", source, false, `{"op":"remember","args":{"request":"snapshot-note","kind":"goal","text":"synthetic backup marker"}}`)
	invoke("backup", source, false, "", "--out", backup)
	invoke("backup", source, true, "", "--out", backup)
	raw, err := os.ReadFile(backup)
	if err != nil || bytes.Contains(raw, []byte("synthetic backup marker")) {
		t.Fatal("snapshot protection")
	}
	for _, offset := range []int{0, 25, len(raw) / 2, len(raw) - 1} {
		bad := bytes.Clone(raw)
		bad[offset] ^= 1
		if err := os.WriteFile(backup, bad, 0600); err != nil {
			t.Fatal(err)
		}
		invoke("restore", recovered, true, "", "--from", backup)
		if _, err := os.Stat(filepath.Join(recovered, "vault.db")); !os.IsNotExist(err) {
			t.Fatal("invalid snapshot installed")
		}
	}
	if err := os.WriteFile(backup, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if invoke("restore", recovered, false, "", "--from", backup)["id"] != id {
		t.Fatal("identity lost")
	}
	invoke("restore", recovered, true, "", "--from", backup)
	status := invoke("run", recovered, false, `{"op":"status"}`)["result"].(map[string]any)
	if status["memories"] != float64(1) {
		t.Fatal("state lost")
	}
}
