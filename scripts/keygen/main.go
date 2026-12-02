// Command keygen makes a new ed25519 release key, for update.NextKeys (or,
// at a rotation, update.PublicKey). Run it on a machine that is offline.
//
//	go run ./scripts/keygen next.key
//
// It writes the private seed (base64, what scripts/sign reads from
// ABA_SIGNING_KEY or ABA_SIGNING_KEY_FILE) to the file, readable by its
// owner only, refuses to overwrite one, and prints the public half to put in
// internal/update. See docs/release-security.md.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: keygen <file for the private key>")
		os.Exit(2)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail(err)
	}
	f, err := os.OpenFile(os.Args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fail(err)
	}
	if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed())); err != nil {
		f.Close()
		os.Remove(os.Args[1])
		fail(err)
	}
	if err := f.Close(); err != nil {
		fail(err)
	}
	fmt.Println("private key written to", os.Args[1], "(keep it offline, in two places)")
	fmt.Println("public key, for internal/update:")
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "keygen:", err)
	os.Exit(1)
}
