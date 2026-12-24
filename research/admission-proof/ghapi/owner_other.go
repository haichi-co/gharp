//go:build !unix

package ghapi

import "io/fs"

func rootOwned(fs.FileInfo) bool { return false }
