package main

import (
	"bytes"
	"os"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

func TestDemoAnswer(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "TMPDIR", "TEMP", "TMP"} {
		t.Setenv(key, dir)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"demo", "--answer"}, `{"available_upper_bound":12,"need_12":"not_guaranteed","need_13":"ruled_out","verified":true,"wrong_question_rejected":true}`},
		{[]string{"demo"}, `{"after_approval":1,"before_approval":0,"delivery":"saved","evidence":"示例项目使用深蓝色。","recall_network":false}`},
	} {
		var out bytes.Buffer
		if err := run(t.Context(), tc.args, nil, &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != tc.want+"\n" {
			t.Fatalf("unexpected %v output", tc.args)
		}
	}
	for _, args := range [][]string{{"--profile", "existing"}, {"--network"}, {"--answer"}} {
		var out bytes.Buffer
		if err := run(t.Context(), append([]string{"demo", "--answer"}, args...), nil, &out); err != p.ErrInvalid || out.Len() != 0 {
			t.Fatalf("accepted extra demo options %v", args)
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("demo left files behind")
	}
}
