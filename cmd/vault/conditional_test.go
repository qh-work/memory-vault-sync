package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qh-work/memory-vault-sync/internal/api"
	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestSingleConditionalEdit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	call := func(op, input string, want error, flags ...string) map[string]any {
		t.Helper()
		args := append([]string{op, "--profile", "trial"}, flags...)
		var out bytes.Buffer
		err := run(t.Context(), args, strings.NewReader(input), &out)
		var reply map[string]any
		if err != want || json.Unmarshal(out.Bytes(), &reply) != nil || reply["ok"] != (want == nil) {
			t.Fatalf("%s: %v, %s", op, err, &out)
		}
		if want != nil && reply["error"] != p.Code(want) {
			t.Fatalf("wrong failure %v", reply)
		}
		return reply
	}
	save := func(text, rev string, want error) string {
		t.Helper()
		r := call("remember", text, want, "--topic", "蓝鲸海报", "--if-rev", rev)
		if want != nil {
			return ""
		}
		revision, _ := r["rev"].(string)
		if len(revision) != 22 || r["saved"] != true {
			t.Fatal("missing revision")
		}
		return revision
	}
	read := func(query string, flags ...string) map[string]any {
		t.Helper()
		r := call("recall", query, nil, flags...)
		return r["hits"].([]any)[0].(map[string]any)
	}
	const first = "蓝鲸海报初稿\n" + `{"remember":"not a request","if_rev":"new"}`
	a := save(first, "new", nil)
	save(first, "new", p.ErrConflict)
	if hit := read("蓝鲸海报"); hit["rev"] != nil || hit["text"] != first {
		t.Fatal("default read changed")
	}
	for range 2 {
		if hit := read("蓝鲸海报", "--for-edit"); hit["rev"] != a || hit["text"] != first {
			t.Fatal("wrong edit source")
		}
	}
	b := save("蓝鲸海报待审稿", a, nil)
	save("旧内容", a, p.ErrConflict)
	call("remember", "错误主题", p.ErrConflict, "--topic", "金鱼", "--if-rev", b)
	if hit := read("蓝鲸海报", "--for-edit"); hit["rev"] != b || hit["text"] != "蓝鲸海报待审稿" {
		t.Fatal("lost correction")
	}
	c := save(first, b, nil)
	if c == a {
		t.Fatal("stale rev revived after A-B-A")
	}
	save("旧内容", a, p.ErrConflict)
	for _, tc := range []struct{ topic, text, flag string }{
		{"海风", "海风活动已取消", "check"}, {"祁连", strings.Repeat("旅", 100), "truncated"},
	} {
		call("remember", tc.text, nil, "--topic", tc.topic)
		if hit := read(tc.topic, "--for-edit"); hit["rev"] != nil || hit[tc.flag] != true {
			t.Fatalf("unsafe revision %v", hit)
		}
	}
	call("remember", "unlabelled", nil)
	call("remember", "秋季活动，展厅 C14", nil, "--topic", "活动", "--aka", "秋季展览")
	for _, name := range []string{"unlabelled", "秋季展览", "春季展览", "C14"} {
		reply := call("recall", name, nil, "--for-edit")
		if len(reply["hits"].([]any)) != 0 || reply["partial"] != false {
			t.Fatal("keyword selected an edit target")
		}
	}
	hit := read("活动", "--for-edit")
	if hit["aka"] != "秋季展览" || hit["rev"] == nil || read("活动")["aka"] != nil {
		t.Fatal("alias should only be visible in the local editing view")
	}
}

func TestSingleEditFlags(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, args := range [][]string{
		{"remember", "--if-rev", "new"},
		{"remember", "--topic", "p", "--if-rev", ""},
		{"remember", "--topic", "p", "--if-rev="},
		{"remember", "--topic", "p", "--if-rev", "bad"},
		{"remember", "--topic", "p", "--if-rev", strings.Repeat("A", 21) + "B"},
		{"remember", "--topic", "p", "--if-rev", "new", "--if-rev", "new"},
		{"remember", "--topic", "p", "--aka", "--if-rev=bad"},
		{"remember", "--topic", "--request", "--if-rev", "new"},
		{"remember", "--topic", "p", "--aka", "--network", "--if-rev", "new"},
		{"remember", "--topic", "p", "--if-rev", "new", "--request", "check_001"},
		{"remember", "--for-edit"}, {"recall", "--if-rev", "new"},
		{"recall", "--for-edit", "--brief"}, {"recall", "--for-edit=false"},
		{"agent", "--for-edit"}, {"mcp", "--if-rev", "new"},
	} {
		if _, err := parse(args[0], append([]string{"--profile", "trial"}, args[1:]...)); err != p.ErrInvalid {
			t.Fatal(args)
		}
	}
	if _, err := parse("remember", []string{"--profile", "trial", "--topic=-text", "--if-rev", "-" + strings.Repeat("A", 21)}); err != nil {
		t.Fatal("valid dash-prefixed token rejected")
	}
	explicit := []string{"--state", "local", "--key-file", "key"}
	if _, err := parse("remember", append(explicit, "--topic", "p", "--if-rev", "new")); err != p.ErrInvalid {
		t.Fatal("explicit writer")
	}
	if _, err := parse("recall", append(explicit, "--for-edit")); err != p.ErrInvalid {
		t.Fatal("explicit reader")
	}
	opts, err := parse("recall", []string{"--profile", "trial", "--for-edit"})
	if err != nil || opts.create {
		t.Fatal("edit query must not create")
	}
	reader := api.Server{Access: opts.access}
	r := reader.HandleAgent(t.Context(), []byte(`{"remember":"forbidden"}`))
	if reply, ok := r.(api.Response); !ok || reply.Error != "unauthorized" {
		t.Fatal("reader gained remember")
	}
	var out bytes.Buffer
	err = run(t.Context(), []string{"remember", "--profile", "typo", "--topic", "p", "--if-rev", strings.Repeat("A", 22)}, strings.NewReader("data"), &out)
	if !os.IsNotExist(err) {
		t.Fatal("missing profile update did not fail")
	}
	for _, tc := range []struct{ topic, aka, text string }{
		{"test", "label", ""}, {"test", "label", strings.Repeat("a", 1025)},
		{" ", "label", "draft"}, {"test", " ", "draft"}, {"test", "label", " "},
	} {
		args := []string{"remember", "--profile", "typo", "--topic", tc.topic, "--aka", tc.aka, "--if-rev", "new"}
		if err = run(t.Context(), args, strings.NewReader(tc.text), &out); err != p.ErrInvalid {
			t.Fatalf("invalid creation input: %v", err)
		}
	}
	if _, err = os.Stat(filepath.Join(home, ".memory-vault")); !os.IsNotExist(err) {
		t.Fatal("missing profile created")
	}
}

// While a new process is still reading stdin, a different writer must be
// able to advance the same topic. Check the precondition after that write.
func TestDelayedEditDoesNotLockOrOverwrite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	write := func(text, expected string) string {
		t.Helper()
		var out bytes.Buffer
		args := []string{"remember", "--profile", "shared", "--topic", "atlas", "--if-rev", expected}
		if err := run(t.Context(), args, strings.NewReader(text), &out); err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Rev string `json:"rev"`
		}
		if json.Unmarshal(out.Bytes(), &reply) != nil || len(reply.Rev) != 22 {
			t.Fatal("no revision")
		}
		return reply.Rev
	}
	first := write("Atlas B12", "new")
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	waiting := &blockedEdit{started: started, release: release, Reader: strings.NewReader("Atlas B12 reminder")}
	result := make(chan error, 1)
	go func() {
		args := []string{"remember", "--profile", "shared", "--topic", "atlas", "--if-rev", first}
		result <- run(t.Context(), args, waiting, new(bytes.Buffer))
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("before read: %v", err)
	}
	second := write("Atlas C14", first)
	release <- struct{}{}
	if err := <-result; err != p.ErrConflict {
		t.Fatalf("late writer: %v", err)
	}
	var out bytes.Buffer
	args := []string{"recall", "--profile", "shared", "--for-edit"}
	if err := run(t.Context(), args, strings.NewReader(" Atlas "), &out); err != nil ||
		!bytes.Contains(out.Bytes(), []byte(second)) || !bytes.Contains(out.Bytes(), []byte("Atlas C14")) {
		t.Fatal("lost winner", err)
	}
}

type blockedEdit struct {
	*strings.Reader
	started, release chan struct{}
}

func (r *blockedEdit) Read(p []byte) (int, error) {
	if r.started != nil {
		close(r.started)
		r.started = nil
		<-r.release
	}
	return r.Reader.Read(p)
}
