//go:build !unix && !windows

package store

import "os"

const openGuard = 0

func privateEntry(st os.FileInfo, _ *os.File) bool { return st.Mode().Perm()&0077 == 0 }
