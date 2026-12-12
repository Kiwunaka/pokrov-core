//go:build !windows

package room

import "os/exec"

func hideWindow(*exec.Cmd) {}
