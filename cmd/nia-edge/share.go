package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
)

// shareScript shares a folder of the machine with the agent: the installer
// put it there (install/share-linux.sh), with Hermes' helper beside it.
const shareScript = "/usr/local/lib/nia-edge/share-linux.sh"

// share runs the script as root, with a fixed program and the person's own
// arguments: sudo nia-edge share <folder> [--read-only] | --remove <folder> | --list.
func share(args []string, stdout, stderr io.Writer) int {
	if _, err := os.Stat(shareScript); err != nil {
		fmt.Fprintf(stderr, "nia-edge: %s is missing: install nia-edge again (curl -fsSL https://get.euthyna.io | sh)\n", shareScript)
		return 2
	}
	command := exec.Command("/bin/sh", append([]string{shareScript}, args...)...)
	command.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if agent := os.Getenv("NIA_AGENT"); agent != "" {
		command.Env = append(command.Env, "NIA_AGENT="+agent)
	}
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, stdout, stderr
	if err := command.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return exit.ExitCode()
		}
		fmt.Fprintf(stderr, "nia-edge: %v\n", err)
		return 1
	}
	return 0
}
