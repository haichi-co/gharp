//go:build !linux && !windows

package protocol

import "os"

func lockAgentFile(*os.File) error { return ErrStore }
