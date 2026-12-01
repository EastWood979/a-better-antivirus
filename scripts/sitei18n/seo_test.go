package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/net/html"
)

func allPages(t *testing.T) (string, []Page) {
	t.Helper()
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	made, err := All(root)
	if err != nil {
		t.Fatal(err)
	}
	pages, err := Pages(root, made)
	if err != nil {
		t.Fatal(err)
	}
	return root, pages
}

// sitemap.xml and llms-full.txt are what the pages make now.
func TestSitemapAndLLMSFullAreUpToDate(t *testing.T) {
	root, pages := allPages(t)
	dates, err := ReadDates(root)
	if err != nil {
		t.Fatal(err)
	}
	want, _, err := Sitemap(pages, dates, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "site", "sitemap.xml")); !bytes.Equal(got, want) {
		t.Error("site/sitemap.xml is out of date: go run ./scripts/sitei18n")
	}
	llms, err := os.ReadFile(filepath.Join(root, "site", "llms.txt"))
	if err != nil {
		t.Fatal(err)
	}
	full, err := LLMSFull(llms, pages)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "site", "llms-full.txt")); !bytes.Equal(got, full) {
		t.Error("site/llms-full.txt is out of date: go run ./scripts/sitei18n")
	}
}

// What every page needs to be found, understood and shown well by search
// engines and AI assistants.
func TestEveryPageIsFindable(t *testing.T) {
	root, pages := allPages(t)
	byURL := map[string]info{}
	titles, descs := map[string]string{}, map[string]string{}
	for _, p := range pages {
		doc, err := html.Parse(bytes.NewReader(p.Body))
		if err != nil {
			t.Fatal(err)
		}
		in := pageInfo(doc)
		byURL[p.URL] = in
		where := "site/" + p.File
		if in.h1 != 1 {
			t.Errorf("%s: %d <h1>, want 1", where, in.h1)
		}
		if n := utf8.RuneCountInString(in.title); n < 20 || n > 75 {
			t.Errorf("%s: title is %d characters (20 to 75): %q", where, n, in.title)
		}
		if n := utf8.RuneCountInString(in.description); n < 70 || n > 200 {
			t.Errorf("%s: description is %d characters (70 to 200)", where, n)
		}
		if other, dup := titles[in.title]; dup {
			t.Errorf("%s: same title as %s", where, other)
		}
		if other, dup := descs[in.description]; dup {
			t.Errorf("%s: same description as %s", where, other)
		}
		titles[in.title], descs[in.description] = where, where
		if in.canonical != p.URL || in.ogURL != p.URL {
			t.Errorf("%s: canonical %q and og:url %q should both be %q", where, in.canonical, in.ogURL, p.URL)
		}
		if in.ogTitle == "" {
			t.Errorf("%s: no og:title", where)
		}
		if in.lang == "" || in.alternates[in.lang] != p.URL {
			t.Errorf("%s: <html lang=%q> should have an hreflang pointing at the page itself", where, in.lang)
		}
		if in.alternates["x-default"] == "" {
			t.Errorf("%s: no hreflang x-default", where)
		}
		for _, img := range findAll(doc, func(n *html.Node) bool { return n.Data == "img" }) {
			if !hasAttr(img, "alt") {
				t.Errorf("%s: an <img> without alt (%s)", where, getAttr(img, "src"))
			}
		}
		checkLD(t, where, doc, in)
		checkLinks(t, root, p, doc)
	}
	// hreflang goes both ways: every page a page names names it back.
	for u, in := range byURL {
		for h, alt := range in.alternates {
			other, ok := byURL[alt]
			if !ok {
				t.Errorf("%s: hreflang %s points at %s, which isn't a page in the sitemap", u, h, alt)
				continue
			}
			if h != "x-default" && other.alternates[in.lang] != u {
				t.Errorf("%s names %s (%s), but that page doesn't name it back as %s", u, alt, h, in.lang)
			}
		}
	}
}

func hasAttr(n *html.Node, k string) bool {
	for _, a := range n.Attr {
		if a.Key == k {
			return true
		}
	}
	return false
}

// checkLD: the structured data parses, says only what the page says, and has
// no ratings or reviews (ABA has none to show).
func checkLD(t *testing.T, where string, doc *html.Node, in info) {
	if len(in.jsonLD) == 0 {
		t.Errorf("%s: no structured data (JSON-LD)", where)
	}
	for _, raw := range in.jsonLD {
		var v map[string]any
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Errorf("%s: JSON-LD doesn't parse: %v", where, err)
			continue
		}
		if v["@context"] != "https://schema.org" {
			t.Errorf("%s: JSON-LD @context is %v", where, v["@context"])
		}
		for _, banned := range []string{`"aggregateRating"`, `"review"`, `"reviewRating"`, `"ratingValue"`} {
			if strings.Contains(raw, banned) {
				t.Errorf("%s: JSON-LD has %s: ABA has no ratings or reviews to show", where, banned)
			}
		}
		graph, _ := v["@graph"].([]any)
		for _, node := range graph {
			n, _ := node.(map[string]any)
			switch n["@type"] {
			case "TechArticle", "Article":
				h1 := text(find(doc, func(n *html.Node) bool { return n.Data == "h1" }))
				if n["headline"] != h1 {
					t.Errorf("%s: headline %q isn't the h1 %q", where, n["headline"], h1)
				}
				if n["url"] != in.canonical || n["description"] != in.description {
					t.Errorf("%s: the article's url or description isn't the page's", where)
				}
				shown := find(doc, func(n *html.Node) bool { return n.Data == "time" && hasClass(n.Parent, "updated") })
				if shown == nil || n["dateModified"] != getAttr(shown, "datetime") {
					t.Errorf("%s: dateModified %v isn't the date shown on the page (.updated time)", where, n["dateModified"])
				}
			case "FAQPage":
				if n["url"] != in.canonical || n["inLanguage"] != in.lang {
					t.Errorf("%s: the FAQPage's url or language isn't the page's", where)
				}
			}
		}
	}
}

// checkLinks: every link into the site goes to a file that's there.
func checkLinks(t *testing.T, root string, p Page, doc *html.Node) {
	base, _ := url.Parse(p.URL)
	for _, n := range findAll(doc, func(n *html.Node) bool {
		return n.Data == "a" || n.Data == "link" || n.Data == "img" || n.Data == "source"
	}) {
		for _, k := range []string{"href", "src"} {
			v := getAttr(n, k)
			if v == "" || strings.HasPrefix(v, "#") || strings.HasPrefix(v, "mailto:") {
				continue
			}
			u, err := base.Parse(v)
			if err != nil || u.Host != base.Host {
				continue
			}
			f := filepath.Join(root, "site", filepath.FromSlash(strings.TrimPrefix(u.Path, "/")))
			if strings.HasSuffix(u.Path, "/") {
				f = filepath.Join(f, "index.html")
			}
			if _, err := os.Stat(f); err != nil {
				t.Errorf("site/%s: %s=%q goes nowhere (%s)", p.File, k, v, u.Path)
			}
		}
	}
}

// robots.txt lets everyone in (the AI crawlers by name), points at the
// sitemap, and uses only directives every checker knows.
func TestRobotsTxt(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "site", "robots.txt"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "\nSitemap: "+site+"sitemap.xml\n") {
		t.Error("robots.txt: no Sitemap line")
	}
	for _, bot := range []string{"Googlebot", "Bingbot", "GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-User", "Claude-SearchBot", "PerplexityBot", "Perplexity-User", "Google-Extended", "Applebot-Extended"} {
		if !strings.Contains(s, "\nUser-agent: "+bot+"\n") {
			t.Errorf("robots.txt: %s isn't named", bot)
		}
	}
	known := regexp.MustCompile(`^(#.*|User-agent: \S+|Allow: /\S*|Disallow: /\S+|Sitemap: https://\S+|)$`)
	for i, line := range strings.Split(s, "\n") {
		if !known.MatchString(line) {
			t.Errorf("robots.txt line %d: %q (only User-agent, Allow, Disallow with a path, Sitemap)", i+1, line)
		}
	}
}

// llms.txt follows llmstxt.org (an H1, then a > summary), is plain ASCII,
// and every page of this site it links to is there.
func TestLLMSTxt(t *testing.T) {
	root, pages := allPages(t)
	b, err := os.ReadFile(filepath.Join(root, "site", "llms.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	if !strings.HasPrefix(lines[0], "# ") || !strings.HasPrefix(lines[2], "> ") {
		t.Error("llms.txt: should start with '# name', a blank line and '> summary'")
	}
	for i, r := range string(b) {
		if r > 126 {
			t.Errorf("llms.txt: not ASCII at byte %d (%q)", i, r)
			break
		}
	}
	urls := map[string]bool{}
	for _, p := range pages {
		urls[p.URL] = true
	}
	for _, m := range regexp.MustCompile(`https://abetterantivirus\.com/[^\s)#]*`).FindAllString(string(b), -1) {
		path := strings.TrimPrefix(m, site)
		if urls[m] {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, "site", filepath.FromSlash(path))); err != nil || strings.HasSuffix(m, "/") {
			t.Errorf("llms.txt links to %s, which isn't on the site", m)
		}
	}
}
