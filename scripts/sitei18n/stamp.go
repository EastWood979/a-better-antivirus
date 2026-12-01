package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// The pages' own stylesheets and scripts keep their names from one version of
// the site to the next, and a browser may keep a copy for hours (Cloudflare
// Pages sends max-age=14400). After the v0.11.0 redesign, a browser that had
// the old site's css/site.css showed the new page with the old stylesheet:
// unstyled buttons, a red box, a giant black shield. So every reference to a
// .css or .js file of this site carries "?v=" and the first 8 hex digits of
// the file's SHA-256: a changed file is a new address, fetched at once; an
// unchanged one stays cached.

var assetRef = regexp.MustCompile(`((?:href|src)=")([^"?#:]+\.(?:css|js))(?:\?v=[0-9a-f]{8})?(")`)

// assetHash is the "?v=" value for the site file a page in dir refers to as
// ref ("../css/site.css", "/css/site.css", "app.js"), or "" when ref isn't a
// file of the site.
func assetHash(site, dir, ref string) string {
	var rel string
	if strings.HasPrefix(ref, "/") {
		rel = path.Clean(ref[1:])
	} else {
		rel = path.Clean(path.Join(dir, ref))
	}
	if strings.HasPrefix(rel, "..") {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(site, filepath.FromSlash(rel)))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:8]
}

// Stamped is page (at rel, a slash path under site/) with every reference to
// one of the site's .css and .js files carrying its current "?v=".
func Stamped(site, rel string, page []byte) []byte {
	dir := path.Dir(rel)
	return assetRef.ReplaceAllFunc(page, func(m []byte) []byte {
		g := assetRef.FindSubmatch(m)
		h := assetHash(site, dir, string(g[2]))
		if h == "" {
			return m
		}
		return []byte(string(g[1]) + string(g[2]) + "?v=" + h + string(g[3]))
	})
}

// htmlFiles lists the site's pages, as slash paths under site/.
func htmlFiles(site string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(site, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".html") {
			rel, err := filepath.Rel(site, p)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out, err
}

// Stamp brings every page's "?v=" up to date.
func Stamp(root string) error {
	site := filepath.Join(root, "site")
	files, err := htmlFiles(site)
	if err != nil {
		return err
	}
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(site, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		if err := write(root, filepath.Join("site", filepath.FromSlash(rel)), Stamped(site, rel, b)); err != nil {
			return err
		}
	}
	return nil
}
