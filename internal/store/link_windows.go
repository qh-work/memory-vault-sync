package store

import (
	"os"
	"syscall"
)

const openGuard = 0

// On Windows the link count is available from a handle, not Lstat.
func privateEntry(_ os.FileInfo, f *os.File) bool {
	if f == nil {
		return true
	}
	var info syscall.ByHandleFileInformation
	return syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) == nil && info.NumberOfLinks == 1
}
