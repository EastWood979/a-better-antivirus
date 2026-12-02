package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The download section says the newest version in CHANGELOG.md, in every
// language: the site can't fall behind a release. When a release renames
// "## Unreleased", run `go run ./scripts/sitei18n` in the same commit.
func TestSiteSaysTheLatestVersion(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	cl, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := LatestVersion(cl)
	if err != nil {
		t.Fatal(err)
	}
	en, err := os.ReadFile(filepath.Join(root, "site", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(en), VersionLine(v)) {
		t.Errorf("site/index.html doesn't say version %s (CHANGELOG.md's newest): run go run ./scripts/sitei18n", v)
	}
	for _, l := range Langs {
		b, err := os.ReadFile(filepath.Join(root, "site", l.Dir, "index.html"))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, "<b>"+v+"</b> · <a href=\""+repo+"/releases/tag/v"+v+"\">") || strings.Contains(s, "What’s new</a>") {
			t.Errorf("site/%s/index.html: no translated version line for %s: run go run ./scripts/sitei18n", l.Dir, v)
		}
	}
}

func TestLatestVersion(t *testing.T) {
	cl := "# Changelog\n\n## Unreleased\n\n- next\n\n## v0.12.0-beta.1\n\n## v0.11.10\n\n- x\n\n## v0.11.9\n"
	if v, err := LatestVersion([]byte(cl)); err != nil || v != "0.11.10" {
		t.Errorf("got %q, %v", v, err)
	}
	if _, err := LatestVersion([]byte("# Changelog\n\n## Unreleased\n")); err == nil {
		t.Error("no released version, no error")
	}
	page := []byte("<p class=\"sec-sub\">x</p>\n    <p class=\"ver\">old</p>\n")
	out, err := WithVersion(page, "1.2.3")
	if err != nil || !strings.Contains(string(out), VersionLine("1.2.3")) || strings.Contains(string(out), "old") {
		t.Errorf("%s, %v", out, err)
	}
	if _, err := WithVersion([]byte("no line"), "1.2.3"); err == nil {
		t.Error("a page without the line went through")
	}
}
