package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	blindPS     = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	blindReg    = `C:\Windows\System32\reg.exe`
	blindExp    = `C:\Windows\explorer.exe`
	blindLoader = `C:\Users\bob\AppData\Local\Temp\setup_x64.exe`
)

// blindSetup is an engine whose fake knows Windows' own programs as signed.
func blindSetup(preset string) (*Engine, *fakeOps) {
	e, f := setup(preset)
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	for _, p := range []string{blindPS, blindReg, blindExp} {
		f.sigs[p] = ms
	}
	return e, f
}

// undoCounter is a change's Undo that counts its calls.
type undoCounter struct{ n int }

func (u *undoCounter) undo() (string, error) { u.n++; return "removed the exclusion", nil }

func exclusion(pid uint32, image, target string, u *undoCounter) *detect.Access {
	return &detect.Access{Op: detect.OpBlind, PID: pid, Image: image, Time: time.Now(), User: `PC\bob`,
		Blind: &detect.Blind{Kind: "exclusion", Key: "exclusion paths " + strings.ToLower(target), Target: target,
			What: "added an exclusion to Defender: the folder " + target, How: "Windows' WMI log", Undo: u.undo}}
}

// PowerShell, started by an unsigned loader in Temp, excludes a folder: both
// are frozen, the loader is the one shown, the exclusion is put back.
func TestBlinderFrozenAndPutBack(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200], f.images[100] = blindPS, blindLoader
	f.parents[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}, {PID: 50, Image: blindExp, CreateTime: 1}}
	u := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `C:\Users\bob\AppData\Local\Temp`, u))
	a := only(f)
	if a == nil || a.Kind != alerts.KindDefender || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if a.Process == nil || a.Process.Image != blindLoader || a.Process.PID != 100 {
		t.Fatalf("want the loader shown: %+v", a.Process)
	}
	if !a.Did(config.ActionFreeze) || !a.Did(config.ActionPutBack) || u.n != 1 {
		t.Fatalf("want frozen and put back (undo %d): %+v", u.n, a.Actions)
	}
	if !hasPID(f.suspended, 200) || !hasPID(f.suspended, 100) {
		t.Fatalf("want powershell and its loader frozen: %v", f.suspended)
	}
	if len(f.blocked) != 1 || f.blocked[0] != blindLoader {
		t.Fatalf("want only the loader cut off: %v", f.blocked)
	}
	if !strings.Contains(a.Title, "setup_x64.exe") || !strings.Contains(a.Summary, "put it back") {
		t.Fatalf("title %q summary %q", a.Title, a.Summary)
	}
	if !strings.Contains(strings.Join(a.Verdict.Reasons, "|"), "how ABA knows") {
		t.Fatalf("reasons: %v", a.Verdict.Reasons)
	}

	// Its next change within the window joins the alert, and is put back too.
	u2 := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `C:\ProgramData\x`, u2))
	if len(f.saved) != 1 || u2.n != 1 {
		t.Fatalf("want one alert with both, both put back: %d alerts, undo %d", len(f.saved), u2.n)
	}
	if a := only(f); len(a.Baits) != 2 {
		t.Fatalf("want two changes on the alert: %+v", a.Baits)
	}

	// Reported again within seconds (Defender's log after the WMI one): once.
	u3 := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `C:\ProgramData\x`, u3))
	if u3.n != 0 || len(only(f).Baits) != 2 {
		t.Fatalf("want the repeat dropped: undo %d, %d changes", u3.n, len(only(f).Baits))
	}
}

// You, at an administrator console: told, nothing frozen, nothing undone.
func TestBlinderFromExplorerWarns(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200] = blindPS
	f.parents[200] = []procinfo.Ancestor{{PID: 50, Image: blindExp, CreateTime: 1}}
	u := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `D:\dev`, u))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || len(f.suspended) != 0 || u.n != 0 || a.Did(config.ActionPutBack) {
		t.Fatalf("want a warning only: %+v suspended %v undo %d", a, f.suspended, u.n)
	}
	if !strings.Contains(strings.Join(a.Verdict.Reasons, "|"), "Manage settings > Exclusions") {
		t.Fatalf("want how to undo it yourself: %v", a.Verdict.Reasons)
	}
}

// What Tamper Protection stopped is reported (a program tried), not undone.
func TestBlockedChangeIsNotUndone(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[100] = blindLoader
	u := &undoCounter{}
	oa := &detect.Access{Op: detect.OpBlind, PID: 100, Image: blindLoader, Time: time.Now(),
		Blind: &detect.Blind{Kind: "protection", Key: "protection disablerealtimemonitoring", Target: "real-time protection",
			What: "tried to switch off Defender's real-time protection", Blocked: true, Undo: u.undo}}
	e.HandleAccess(oa)
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || a.Did(config.ActionPutBack) || u.n != 0 {
		t.Fatalf("want it frozen, nothing undone: %+v undo %d", a, u.n)
	}
	if !strings.Contains(a.Title, "tried to switch Defender off") {
		t.Fatalf("title %q", a.Title)
	}
}

// reg.exe that has exited, started by a loader that has too: found through
// the record of what started what; nothing to freeze, still put back.
func TestExitedRegWriterFoundByLineage(t *testing.T) {
	e, f := blindSetup("balanced")
	f.gone[300], f.gone[100] = true, true
	f.lineage[300] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 7}}
	u := &undoCounter{}
	oa := &detect.Access{Op: detect.OpBlind, PID: 300, Image: blindReg, Created: 5, Time: time.Now(),
		Blind: &detect.Blind{Kind: "abe", Key: `policy hklm\software\policies\google\chrome\applicationboundencryptionenabled`, Target: "Chrome",
			Setting: `HKLM\SOFTWARE\Policies\Google\Chrome\ApplicationBoundEncryptionEnabled`, Strong: true,
			What: "switched off Chrome's App-Bound Encryption", Undo: u.undo}}
	e.HandleAccess(oa)
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || u.n != 1 || len(f.suspended) != 0 {
		t.Fatalf("want critical, put back, nothing to freeze: %+v undo %d suspended %v", a, u.n, f.suspended)
	}
	if a.Process == nil || a.Process.Image != blindLoader || !a.Process.Exited || a.Process.PID != 0 {
		t.Fatalf("want the exited loader shown: %+v", a.Process)
	}
}

// Nobody known (no PID): a strong change is critical and undone anyway.
func TestStrongChangeByNobodyKnown(t *testing.T) {
	e, f := blindSetup("balanced")
	u := &undoCounter{}
	e.HandleAccess(&detect.Access{Op: detect.OpBlind, Time: time.Now(),
		Blind: &detect.Blind{Kind: "browser-file", Key: `file c:\program files\google\chrome\application\version.dll`, Target: "Chrome",
			Setting: `C:\Program Files\Google\Chrome\Application\version.dll`, Strong: true,
			What: "put a file nothing vouches for in Chrome's install folder", Undo: u.undo}})
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || a.Process != nil || u.n != 1 {
		t.Fatalf("want critical and undone: %+v undo %d", a, u.n)
	}
	if !strings.HasPrefix(a.Verdict.Reasons[0], "A program running as administrator") {
		t.Fatalf("reasons: %v", a.Verdict.Reasons)
	}
}

// An ignore rule for the Defender watch trusts the program behind it.
func TestBlinderIgnoredByRule(t *testing.T) {
	e, f := blindSetup("balanced")
	e.cfg.Ignore = []config.IgnoreRule{{Path: blindLoader, Baits: []string{DefenderWatch}}}
	e.Configure(e.cfg, stateWithAll())
	f.images[200], f.images[100] = blindPS, blindLoader
	f.parents[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}}
	u := &undoCounter{}
	e.HandleAccess(exclusion(200, blindPS, `C:\x`, u))
	if len(f.saved) != 0 || u.n != 0 || len(f.suspended) != 0 {
		t.Fatalf("want it ignored: %d alerts, undo %d", len(f.saved), u.n)
	}
}

// The same PID reused by another program after the change: not touched.
func TestBlinderPIDReused(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200] = `C:\Program Files\Other\other.exe`
	u := &undoCounter{}
	oa := exclusion(200, blindLoader, `C:\x`, u)
	oa.Created = 42 // (the fake's live one started at 1)
	e.HandleAccess(oa)
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || len(f.suspended) != 0 || u.n != 1 {
		t.Fatalf("want critical, undone, nobody frozen: %+v suspended %v", a, f.suspended)
	}
	if a.Process == nil || a.Process.Image != blindLoader || a.Process.PID != 0 {
		t.Fatalf("want the exited writer shown by its file: %+v", a.Process)
	}
}

// The same loader run again (a new process of the same file) after the
// first was dealt with: its own alert, and it's frozen too.
func TestBlinderRunAgainIsFrozenAgain(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[200], f.images[100] = blindPS, blindLoader
	f.parents[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}}
	e.HandleAccess(exclusion(200, blindPS, `C:\a`, &undoCounter{}))
	f.gone[100], f.gone[200] = true, true // (killed)
	f.images[300], f.images[110] = blindReg, blindLoader
	f.parents[300] = []procinfo.Ancestor{{PID: 110, Image: blindLoader, CreateTime: 1}}
	u := &undoCounter{}
	oa := exclusion(300, blindReg, `C:\b`, u)
	oa.Blind.Key = "other"
	e.HandleAccess(oa)
	if len(f.saved) != 2 || u.n != 1 || !hasPID(f.suspended, 110) || !hasPID(f.suspended, 300) {
		t.Fatalf("want a second alert with the new copy frozen: %d alerts, suspended %v, undo %d", len(f.saved), f.suspended, u.n)
	}
}

// reg.exe that has exited, with nothing known of what started it (the change
// was made while ABA was stopped): the tool isn't called a stealer.
func TestOnlyTheToolKnown(t *testing.T) {
	e, f := blindSetup("balanced")
	f.gone[300] = true
	u := &undoCounter{}
	e.HandleAccess(&detect.Access{Op: detect.OpBlind, PID: 300, Image: blindReg, Created: 5, Time: time.Now(),
		Blind: &detect.Blind{Kind: "abe", Key: "k", Target: "Chrome", Setting: `HKLM\SOFTWARE\Policies\Google\Chrome\ApplicationBoundEncryptionEnabled`,
			Strong: true, What: "switched off Chrome's App-Bound Encryption", Undo: u.undo}})
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || u.n != 1 || a.Title != "Something switched off Chrome's password protection (with reg.exe)" {
		t.Fatalf("alert: %+v (title %q) undo %d", a, a.Title, u.n)
	}
	if len(f.blocked) != 0 {
		t.Fatalf("Windows' own reg.exe cut off: %v", f.blocked)
	}
}
