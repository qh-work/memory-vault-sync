package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
	s "github.com/qh-work/memory-vault-sync/internal/store"
)

func TestOnlyLocalNamedNotesReleaseTheLock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, tc := range []struct {
		command string
		opts    []string
		release bool
	}{
		{"mcp", []string{"--notes"}, true},
		{"agent", []string{"--brief"}, true},
		{"mcp", []string{"--allow", "remember"}, true},
		{"agent", []string{"--allow", "remember,recall"}, true},
		{"agent", []string{"--network"}, false},
		{"mcp", []string{"--allow", "receive"}, false},
		{"agent", []string{"--inbox", "blue"}, false},
		{"mcp", []string{"--chat", "blue", "--notes", "--bridge-notes"}, false},
		{"run", nil, false},
	} {
		c, err := parse(tc.command, append([]string{"--profile", "test"}, tc.opts...))
		if err != nil || c.localNotes != tc.release {
			t.Fatalf("%s %+v: %v (%v)", tc.command, tc.opts, c.localNotes, err)
		}
	}
}

func TestSecondClientWaitsForInitialPages(t *testing.T) {
	dir := t.TempDir()
	n := noteProfile{path: filepath.Join(dir, "live", "vault.db"), key: filepath.Join(dir, "keys", "unlock")}
	if err := s.GenerateKey(n.key); err != nil {
		t.Fatal(err)
	}
	// Prebuild the exact bytes the other initializer will make visible.
	db, err := n.create()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(n.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(n.path, 0); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		done := make(chan error, 1)
		go func() { done <- n.start(t.Context(), true) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatal("client raced the initializer", err)
		default:
		}
		if err := os.WriteFile(n.path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestNoteClientCannotRebindAfterLosingKey(t *testing.T) {
	dir := t.TempDir()
	n := noteProfile{path: filepath.Join(dir, "live", "vault.db"), key: filepath.Join(dir, "keys", "unlock")}
	if err := n.start(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := n.acquire(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := os.Rename(n.key, n.key+".away"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.acquire(t.Context()); !errors.Is(err, p.ErrAuth) {
		t.Fatal(err)
	}
	if err := os.Rename(n.key+".away", n.key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.acquire(t.Context()); !errors.Is(err, p.ErrAuth) {
		t.Fatal("stale client rebound", err)
	}
}
