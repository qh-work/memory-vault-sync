//go:build !unix

package store

import "os"

func singleLink(st os.FileInfo) bool { return true }
