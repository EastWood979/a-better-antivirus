package install

import (
	"strings"
	"testing"
)

// Uninstalling says which baits it couldn't delete instead of forgetting
// them quietly (issue #102: macOS can refuse their folders to the terminal).
func TestRemovedWords(t *testing.T) {
	if got := removedWords(17, nil, false); got != "17 removed" {
		t.Errorf("all removed: %q", got)
	}
	got := removedWords(16, []string{"Exodus wallet (remove /Users/x/Library/Application Support/Exodus/exodus.wallet/seed.seco: operation not permitted)"}, true)
	for _, w := range []string{"16 removed", "left behind", "Exodus wallet", "seed.seco", "macOS didn't let ABA delete these files", "Finder"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q: no %q", got, w)
		}
	}
	if strings.Contains(removedWords(1, []string{"x (busy)"}, false), "macOS") {
		t.Error("blamed macOS for an ordinary error")
	}
}
