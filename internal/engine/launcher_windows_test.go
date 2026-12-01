package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Issue #101: a fake movie app installed in AppData (HappnMovie.exe,
// unsigned, three copies running) had a bundled, validly signed javaw.exe
// run its jar, and that read the browser and wallet baits. At the default
// level ABA only told: a signed runtime running a script from AppData was a
// warning. Now what started it decides: frozen the moment it opens the bait,
// with the app that started it and the app's other copies.
func TestRuntimeStartedByAnUnsignedAppIsFrozen(t *testing.T) {
	const (
		javaw  = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		happn  = `C:\Users\bob\AppData\Local\Programs\lmyo1jy\HappnMovie.exe`
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	)
	e, f := setup("balanced")
	signed(f, javaw, "Oracle America, Inc.")
	signed(f, chrome, "Google LLC")
	f.images[2400] = javaw
	f.cmdlines[2400] = javaw + ` -jar C:\Users\bob\AppData\Local\java\app.jar`
	f.parents[2400] = []procinfo.Ancestor{{PID: 5820, Image: happn, CreateTime: 1}, {PID: 4196, Image: chrome, CreateTime: 1}}
	f.parents[5820] = []procinfo.Ancestor{{PID: 4196, Image: chrome, CreateTime: 1}}
	f.running[happn] = []uint32{5820, 4632, 1716}
	e.cfg.InstantFreeze = true
	ok, why := e.DecideInstantWhy(2400, chromeBait)
	if !ok {
		t.Fatalf("must be frozen mid-open at the default level: %s", why)
	}
	e.HandleOpen(2400, chromeBait, time.Now(), []uint32{2400})
	a := lastAlert(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("%+v", a)
	}
	if !strings.Contains(a.Verdict.Reasons[0], "javaw.exe was started by HappnMovie.exe, an unsigned program in your AppData folder") {
		t.Fatalf("reason: %q", a.Verdict.Reasons)
	}
	for _, pid := range []uint32{5820, 4632, 1716} {
		if !hasPID(f.suspended, pid) {
			t.Errorf("HappnMovie.exe (pid %d) must be frozen with it: %v", pid, f.suspended)
		}
	}
	if hasPID(f.suspended, 4196) {
		t.Fatalf("the browser that downloaded it isn't part of it: %v", f.suspended)
	}
	blocked := strings.Join(f.blocked, "|")
	if !strings.Contains(blocked, javaw) || !strings.Contains(blocked, happn) {
		t.Fatalf("both cut off from the internet: %v", f.blocked)
	}
}

// The same Java, its starter gone (or its PID now someone else's): what
// started it can't be told, so it's the warning it was.
func TestRuntimeWhoseLauncherIsGoneStaysAWarning(t *testing.T) {
	const (
		javaw = `C:\Users\bob\AppData\Local\java\java\bin\javaw.exe`
		happn = `C:\Users\bob\AppData\Local\Programs\lmyo1jy\HappnMovie.exe`
	)
	for name, gone := range map[string]bool{"exited": false, "pid reused": true} {
		e, f := setup("balanced")
		signed(f, javaw, "Oracle America, Inc.")
		if gone {
			// Listed, but the process with that PID now was started at another time.
			f.parents[300] = []procinfo.Ancestor{{PID: 290, Image: happn, CreateTime: 7}}
		}
		e.HandleAccess(ev(300, javaw, chromeBait, 1))
		a := only(f)
		// (Held while its signature was checked, then let go.)
		if a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) || hasPID(f.suspended, 290) {
			t.Errorf("%s: %+v suspended=%v", name, a, f.suspended)
		}
	}
}

// Python you run yourself, from a terminal, reading a bait: a warning, as
// before (Balanced doesn't freeze for it).
func TestPythonFromATerminalStaysAWarning(t *testing.T) {
	const (
		python = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		cmd    = `C:\Windows\System32\cmd.exe`
		wt     = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
	)
	e, f := setup("balanced")
	signed(f, python, "Python Software Foundation")
	signed(f, cmd, "Microsoft Windows")
	signed(f, wt, "Microsoft Corporation")
	f.images[400] = python
	f.parents[400] = []procinfo.Ancestor{{PID: 390, Image: cmd, CreateTime: 1}, {PID: 380, Image: wt, CreateTime: 1}}
	e.cfg.InstantFreeze = true
	if ok, why := e.DecideInstantWhy(400, chromeBait); ok {
		t.Fatalf("frozen: %s", why)
	}
	e.HandleAccess(ev(400, python, chromeBait, 1))
	if a := only(f); a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) || hasPID(f.suspended, 390) || hasPID(f.suspended, 380) {
		t.Fatalf("%+v suspended=%v", a, f.suspended)
	}
}
