package appapi

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A bait macOS didn't let ABA plant yet (issue #102) is neither counted as
// planted nor offered to add again: the catalog says why it isn't there.
func TestWaitingBaitIsNotPlanted(t *testing.T) {
	s := catalogSource()
	s.State.Waiting = map[string]*config.WaitingBait{"atomic": {Name: "Atomic wallet", Owner: s.Config.User.SID, Since: time.Now()}}
	before := s.baitsSummary().Total
	for _, it := range s.Catalog().Items {
		if it.ID != "atomic" {
			continue
		}
		if it.Planted || it.Available || it.Reason != waitingReason {
			t.Fatalf("waiting bait in the catalog: %+v", it)
		}
	}
	if s.baitsSummary().Total != before {
		t.Fatal("a waiting bait was counted")
	}
	for _, b := range s.Baits().Items {
		if b.ID == "atomic" {
			t.Fatal("a waiting bait is listed as planted")
		}
	}
}
