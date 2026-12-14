//go:build unix

package store

import (
	"os"
	"syscall"
)

const openGuard = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func privateEntry(st os.FileInfo, _ *os.File) bool {
	stat, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && st.Mode().Perm()&0077 == 0 && (st.IsDir() || stat.Nlink == 1)
}
