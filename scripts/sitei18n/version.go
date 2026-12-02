package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// The download section says which version you get, with a link to what's
// new in it. The site loads nothing from other sites, so the number is
// written into the page here, from CHANGELOG.md: the newest released
// "## vX.Y.Z" heading ("## Unreleased" and betas are skipped). The test
// fails while the page says another version than CHANGELOG.md: when a
// release renames "Unreleased", run `go run ./scripts/sitei18n` with it.

var released = regexp.MustCompile(`(?m)^## v(\d+\.\d+\.\d+)\s*$`)

// LatestVersion is the newest released version in changelog ("0.11.1").
func LatestVersion(changelog []byte) (string, error) {
	m := released.FindSubmatch(changelog)
	if m == nil {
		return "", fmt.Errorf("CHANGELOG.md has no \"## vX.Y.Z\" heading")
	}
	return string(m[1]), nil
}

// VersionLine is the English line under the downloads for version v.
// (Its words are translated by the language files: "<span>Version</span>"
// and "What’s new</a>".)
func VersionLine(v string) string {
	return `<p class="ver"><span>Version</span> <b>` + v + `</b> · <a href="` + repo + `/releases/tag/v` + v + `">What’s new</a></p>`
}

var versionLine = regexp.MustCompile(`<p class="ver">.*</p>`)

// WithVersion is the English page with its version line saying v.
func WithVersion(page []byte, v string) ([]byte, error) {
	if n := len(versionLine.FindAllIndex(page, -1)); n != 1 {
		return nil, fmt.Errorf("site/index.html should have one version line (<p class=\"ver\">), has %d", n)
	}
	return versionLine.ReplaceAll(page, []byte(VersionLine(v))), nil
}

// StampVersion writes CHANGELOG.md's newest version into site/index.html.
func StampVersion(root string) error {
	cl, err := os.ReadFile(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		return err
	}
	v, err := LatestVersion(cl)
	if err != nil {
		return err
	}
	p := filepath.Join(root, "site", "index.html")
	page, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	out, err := WithVersion(page, v)
	if err != nil {
		return err
	}
	return write(root, filepath.Join("site", "index.html"), out)
}
