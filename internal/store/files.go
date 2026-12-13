// Package store owns the single-writer encrypted local database.
package store

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	p "github.com/qh-work/memory-vault-sync/internal/protocol"
)

// SecureFile requires a private regular file. The parent must be controlled by
// the operator. On Windows use an ACL restricted to the current user.
func SecureFile(path string) (os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 || !singleLink(st) {
		return nil, p.ErrAuth
	}
	return st, nil
}

func Key(path string) ([]byte, error) {
	st, err := SecureFile(path)
	if err != nil {
		return nil, err
	}
	if st.Size() != 32 {
		return nil, p.ErrAuth
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, p.ErrAuth
	}
	key := make([]byte, 32)
	if _, err = io.ReadFull(f, key); err != nil {
		return nil, err
	}
	return key, nil
}

func directory(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return p.ErrAuth
	}
	return nil
}

func syncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func WriteNew(path string, write func(io.Writer) error) error {
	if err := directory(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return syncDir(path)
}

// GenerateKey never replaces an earlier key, even if database init is interrupted.
func GenerateKey(path string) error {
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	return WriteNew(path, func(w io.Writer) error {
		n, err := w.Write(key)
		if err == nil && n != len(key) {
			return io.ErrShortWrite
		}
		return err
	})
}

func openFile(create bool) func(string, int, os.FileMode) (*os.File, error) {
	return func(path string, flags int, mode os.FileMode) (*os.File, error) {
		if create && flags&os.O_CREATE != 0 {
			return os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0600)
		}
		st, err := SecureFile(path)
		if err != nil {
			return nil, err
		}
		if st.Size() == 0 {
			return nil, p.ErrCorrupt
		}
		f, err := os.OpenFile(path, flags&^(os.O_CREATE|os.O_TRUNC), mode)
		if err != nil {
			return nil, err
		}
		opened, err := f.Stat()
		if err != nil || !os.SameFile(st, opened) {
			return nil, errors.Join(p.ErrAuth, f.Close())
		}
		return f, nil
	}
}
