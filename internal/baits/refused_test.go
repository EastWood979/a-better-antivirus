package baits

import (
	"io/fs"
	"runtime"
	"syscall"
	"testing"
)

// Only macOS's privacy protection (EPERM there) makes a bait wait; an
// ordinary lack of rights, or anything on Linux (SELinux says EPERM too:
// #60) and Windows, is a real error.
func TestRefused(t *testing.T) {
	eperm := &fs.PathError{Op: "mkdir", Path: "/x/Exodus", Err: syscall.EPERM}
	if got, want := Refused(eperm), runtime.GOOS == "darwin"; got != want {
		t.Errorf("EPERM: %v, want %v", got, want)
	}
	if Refused(&fs.PathError{Op: "mkdir", Path: "/x", Err: syscall.EACCES}) || Refused(nil) {
		t.Error("EACCES or no error taken for macOS's protection")
	}
}
