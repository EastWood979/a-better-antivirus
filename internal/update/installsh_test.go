package update

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// install.sh checks a release against its own copy of the release key, as a
// PEM block. It must be the key the updater trusts, or a rotation
// (docs/release-security.md) that forgets it breaks every Linux install.
// install.ps1 has the same check in installps1_windows_test.go.
func TestInstallShHasTheReleaseKey(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "-----BEGIN PUBLIC KEY-----")
	if i < 0 {
		t.Fatal("install.sh has no PEM release key")
	}
	end := "-----END PUBLIC KEY-----"
	j := strings.Index(s[i:], end)
	if j < 0 {
		t.Fatal("install.sh's release key has no END line")
	}
	// The shell quote right after the END line isn't PEM: cut there.
	block, _ := pem.Decode([]byte(s[i:i+j+len(end)] + "\n"))
	if block == nil {
		t.Fatal("install.sh's release key isn't valid PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("install.sh's release key is a %T, not ed25519", k)
	}
	if got := base64.StdEncoding.EncodeToString(pub); got != PublicKey {
		t.Fatalf("install.sh carries %s, the updater trusts %s", got, PublicKey)
	}
}
