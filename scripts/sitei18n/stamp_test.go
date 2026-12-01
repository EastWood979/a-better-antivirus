package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every page asks for the current version of each stylesheet and script, so
// no browser pairs a new page with an old cached file (v0.11.0 redesign).
// Run `go run ./scripts/sitei18n` after changing one.
func TestAssetsAreStamped(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(root, "site")
	files, err := htmlFiles(site)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(site, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if want := Stamped(site, rel, b); string(want) != string(b) {
			t.Errorf("%s: a stylesheet or script isn't asked for at its current version: run go run ./scripts/sitei18n", rel)
		}
		seen += strings.Count(string(b), "?v=")
	}
	if seen < 10 {
		t.Errorf("only %d stamped references in the whole site", seen)
	}
}

func TestStamped(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "css"), 0o755)
	os.WriteFile(filepath.Join(dir, "css", "site.css"), []byte("body{}"), 0o644)
	h := assetHash(dir, ".", "css/site.css")
	if len(h) != 8 {
		t.Fatalf("hash %q", h)
	}
	in := `<link rel="stylesheet" href="../css/site.css?v=00000000"><script src="/css/site.css"></script><script src="https://x.example/a.js"></script><script src="missing.js"></script>`
	got := string(Stamped(dir, "guide/index.html", []byte(in)))
	want := `<link rel="stylesheet" href="../css/site.css?v=` + h + `"><script src="/css/site.css?v=` + h + `"></script><script src="https://x.example/a.js"></script><script src="missing.js"></script>`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
