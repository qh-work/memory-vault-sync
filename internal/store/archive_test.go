package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// Simulate a partial write without filling the host filesystem.
type limitedArchiveWriter struct {
	dst       io.Writer
	remaining int
	failure   error
}

func (w *limitedArchiveWriter) Write(data []byte) (int, error) {
	n, err := w.dst.Write(data[:min(w.remaining, len(data))])
	w.remaining -= n
	if err == nil && n < len(data) {
		err = w.failure
	}
	return n, err
}

func TestBackupPublishesOnlyCompleteArchives(t *testing.T) {
	root := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	db, err := Open(filepath.Join(root, "source", "vault.db"), key, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var good bytes.Buffer
	if err := db.writeArchive(&good); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "archives")
	path := filepath.Join(dir, "copy.vault")
	for _, tc := range []struct {
		name    string
		limit   int
		failure error
		want    error
	}{
		{"header", 1, syscall.ENOSPC, syscall.ENOSPC},
		{"snapshot", good.Len() - sha256.Size - 1, syscall.ENOSPC, syscall.ENOSPC},
		{"tag", good.Len() - 1, syscall.ENOSPC, syscall.ENOSPC},
		{"short tag", good.Len() - 1, nil, io.ErrShortWrite},
		{"sync", good.Len(), nil, os.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := publishArchive(path, func(w io.Writer) error {
				f := w.(*os.File)
				if filepath.Dir(f.Name()) != dir {
					t.Fatal("archive staged outside the destination directory")
				}
				err := db.writeArchive(&limitedArchiveWriter{w, tc.limit, tc.failure})
				if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("final archive visible during write", statErr)
				}
				if err == nil && tc.name == "sync" {
					// A subsequent Sync must fail, even after a full write.
					return f.Close()
				}
				return err
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatal("partial archive survived failure", files, err)
			}
		})
	}
	if err := db.Backup(path); err != nil {
		t.Fatal("failed to retry backup", err)
	}
	if _, err := SecureFile(path); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, good.Bytes()) {
		t.Fatal("installed archive differs from the complete stream", err)
	}
	if id, err := Restore(filepath.Join(root, "restored", "vault.db"), path, key); err != nil || id != db.Identity().ID {
		t.Fatal("installed archive could not be restored", err)
	}
	// Exercise the public entry point with a source failure after its header.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Backup(path + ".failed"); err == nil {
		t.Fatal("backup of closed database succeeded")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != filepath.Base(path) {
		t.Fatal("source failure left an incomplete file", files, err)
	}
}

func TestArchivePublicationRefusesCollisions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(dir, "copy.vault")
	sentinel := []byte("other writer")
	err := publishArchive(path, func(w io.Writer) error {
		if _, err := io.WriteString(w, "staged bytes"); err != nil {
			return err
		}
		return os.WriteFile(path, sentinel, 0600)
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("racing destination", err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, sentinel) {
		t.Fatal("overwrote racing destination", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("collision left a staged file", files, err)
	}
	unexpected := func(io.Writer) error {
		t.Fatal("started writing to an unsafe destination")
		return nil
	}
	if err := publishArchive(path, unexpected); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing destination", err)
	}
	if runtime.GOOS != "windows" {
		link := path + ".link"
		if err := os.Symlink(path+".missing", link); err != nil {
			t.Fatal(err)
		}
		if err := publishArchive(link, unexpected); !errors.Is(err, os.ErrExist) {
			t.Fatal("dangling symlink", err)
		}
		if err := os.Chmod(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := publishArchive(path+".other", unexpected); !errors.Is(err, p.ErrAuth) {
			t.Fatal("public directory", err)
		}
	}
}
