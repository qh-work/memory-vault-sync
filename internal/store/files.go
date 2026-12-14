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
	if !privateFile(st, nil) {
		return nil, p.ErrAuth
	}
	return st, nil
}

func privateFile(st os.FileInfo, f *os.File) bool {
	return st.Mode().IsRegular() && privateEntry(st, f)
}

// Check both the directory entry and the descriptor, including permissions
// and link count after opening. Never follow a replacement link on Unix.
func openPrivate(path string, flags int) (*os.File, os.FileInfo, error) {
	st, err := SecureFile(path)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, flags|openGuard, 0)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err != nil || !privateFile(opened, f) || !os.SameFile(st, opened) {
		return nil, nil, errors.Join(p.ErrAuth, f.Close())
	}
	return f, opened, nil
}

func Key(path string) ([]byte, error) {
	f, st, err := openPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st.Size() != 32 {
		return nil, p.ErrAuth
	}
	key := make([]byte, 32)
	if _, err = io.ReadFull(f, key); err != nil {
		return nil, err
	}
	return key, nil
}

func privateDirectory(path string, create bool) (os.FileInfo, error) {
	dir := filepath.Dir(path)
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || !privateEntry(st, nil) {
		return nil, p.ErrAuth
	}
	return st, nil
}

func requireAbsent(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		return os.ErrExist
	}
	return err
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
	if _, err := privateDirectory(path, true); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := writeAndSync(f, write); err != nil {
		return err
	}
	return syncDir(path)
}

func writeAndSync(f *os.File, write func(io.Writer) error) error {
	err := write(f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// Stage on the destination volume. Check the original file identity both
// before publication and before cleanup, including after a failed write.
type stagedFile struct {
	name string
	info os.FileInfo
}

func stage(path, pattern string, write func(io.Writer) error) (*stagedFile, error) {
	f, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !privateFile(st, f) {
		return nil, errors.Join(p.ErrAuth, f.Close())
	}
	tmp := &stagedFile{f.Name(), st}
	if err := writeAndSync(f, write); err != nil {
		if cleanupErr := tmp.remove(); cleanupErr != nil {
			return nil, errors.Join(err, cleanupErr)
		}
		return nil, err
	}
	return tmp, nil
}

func (tmp *stagedFile) check() error {
	st, err := SecureFile(tmp.name)
	if err != nil || !os.SameFile(tmp.info, st) {
		return p.ErrAuth
	}
	return nil
}

func (tmp *stagedFile) remove() error {
	if tmp.name == "" {
		return nil
	}
	// A successful no-replace link briefly gives our file two names.
	st, err := os.Lstat(tmp.name)
	if err != nil || !os.SameFile(tmp.info, st) {
		return p.ErrAuth
	}
	if err := os.Remove(tmp.name); err != nil {
		return err
	}
	tmp.name = ""
	return nil
}

func (tmp *stagedFile) installNew(path string) error {
	if err := tmp.check(); err != nil {
		return err
	}
	if err := os.Link(tmp.name, path); err != nil {
		return err
	}
	return tmp.remove()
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

func openFile(create bool, restoring os.FileInfo) func(string, int, os.FileMode) (*os.File, error) {
	return func(path string, flags int, mode os.FileMode) (*os.File, error) {
		if create && flags&os.O_CREATE != 0 {
			return os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0600)
		}
		f, st, err := openPrivate(path, flags&^(os.O_CREATE|os.O_TRUNC))
		if err != nil {
			return nil, err
		}
		if st.Size() == 0 {
			return nil, errors.Join(p.ErrCorrupt, f.Close())
		}
		if restoring != nil && !os.SameFile(st, restoring) {
			return nil, errors.Join(p.ErrAuth, f.Close())
		}
		return f, nil
	}
}
