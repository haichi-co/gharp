//go:build unix

package ghapi

import (
	"io/fs"
	"syscall"
)

func rootOwned(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
