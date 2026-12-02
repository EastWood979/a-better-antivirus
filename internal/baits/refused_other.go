//go:build !darwin

package baits

// Refused: only macOS has a privacy protection that refuses folders to an
// administrator for a while (see refused_darwin.go). Elsewhere an error
// planting a bait is a real one (on Linux, EPERM can be SELinux: #60).
func Refused(err error) bool { return false }
