//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// detach runs nmap in its own session. nmap otherwise switches the terminal
// to raw mode to read keystrokes and may leave it broken.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
