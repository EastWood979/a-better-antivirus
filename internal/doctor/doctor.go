// Package doctor diagnoses a ABA installation and fixes what it can.
//
// The checks are the same on every operating system, except the one for what
// the OS needs switched on to notice bait reads, and the list of sync and
// backup tools to look for: doctor_<os>.go.
package doctor

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
)

type Level int

const (
	OK Level = iota
	Note
	Warning
	Problem
)

type Result struct {
	Level  Level
	Name   string
	Detail string
	Fix    string // command or instruction
}

// Run performs all checks. Some need admin; they're reported as such otherwise.
func Run() []Result {
	var out []Result
	add := func(l Level, name, detail, fix string) { out = append(out, Result{l, name, detail, fix}) }
	admin := procinfo.SelfElevated()

	cfg, err := config.LoadConfig()
	if err != nil {
		add(Problem, "Installed", err.Error(), "aba install")
		return out
	}
	add(OK, "Installed", "since "+cfg.InstalledAt.Format("Jan 2, 2006")+" for "+cfg.User.Name, "")
	st, _ := config.LoadState()

	// Binary version vs installed.
	self, _ := os.Executable()
	if real, err := filepath.EvalSymlinks(self); err == nil {
		self = real // `aba` on the PATH is a link to the installed one (macOS, Linux)
	}
	_, svcErr := os.Stat(paths.InstalledService())
	if svcErr != nil {
		add(Problem, "Program files", "missing "+paths.InstalledService()+": another antivirus may have quarantined it. Run ABA's setup again to repair", "aba install")
	} else if !paths.Under(self, paths.InstallDir()) {
		add(Note, "Program files", "you're running a copy from "+filepath.Dir(self)+"; the installed one is in "+paths.InstallDir(), "")
	}

	// Service. Which program it runs is said in full: people find
	// "File Access Monitor" (famsvc) among their services and wonder what it is.
	s, err := svcctl.Status()
	runs := ""
	if s != svcctl.NotInstalled {
		if prog, err := svcctl.Program(); err == nil && prog != "" {
			runs = ": " + svcctl.Name() + " runs " + prog
			if !paths.Same(prog, paths.InstalledService()) {
				add(Problem, "Service program", svcctl.Name()+" is set to run "+prog+", not ABA's "+paths.InstalledService(), "aba doctor --fix")
			}
		}
	}
	switch {
	case err != nil:
		add(Problem, "Service", err.Error(), "")
	case s == svcctl.Running:
		if st != nil && time.Since(st.Heartbeat) > 3*time.Minute {
			add(Warning, "Service", "running but no heartbeat since "+st.Heartbeat.Format("15:04")+" (see "+paths.LogFile()+")", "aba doctor --fix")
		} else {
			add(OK, "Service", "running"+runs, "")
		}
	case svcErr != nil:
		add(Problem, "Service", string(s)+": ABA isn't protecting this "+platform.PC+" (its program is gone)", "aba install")
	default:
		add(Problem, "Service", string(s)+": ABA isn't protecting this "+platform.PC, "aba doctor --fix")
	}
	// What the system lets run (Windows: Smart App Control, S mode).
	checkAppControl(s == svcctl.Running, add)
	// The warning that says so on the screen when the service isn't running.
	if ok, detail := watchdog.Status(); ok {
		add(OK, "Stopped warning", detail, "")
	} else if admin && s != svcctl.NotInstalled {
		add(Warning, "Stopped warning", "nothing would tell you if ABA stopped: "+detail, "aba doctor --fix")
	}

	// What the operating system needs switched on to notice bait reads at all
	// (on Windows, the audit policy).
	checkDetection(admin, st, add)

	// Baits.
	if st != nil {
		missing, noAudit, retired, total := 0, 0, 0, 0
		for _, bs := range st.Baits {
			if bs.Status == "retired" {
				retired++
				continue
			}
			total++
			for _, f := range bs.Files {
				if _, err := os.Stat(f.Path); err != nil {
					missing++
				} else if admin && f.Audit {
					if ok, _ := baits.HasTripwire(f.Path); !ok {
						noAudit++
					}
				}
			}
		}
		switch {
		case missing > 0:
			add(Warning, "Baits", fmt.Sprintf("%d file(s) missing (the service restores them every 5 minutes)", missing), "aba doctor --fix")
		case noAudit > 0:
			add(Warning, "Baits", fmt.Sprintf(lostTripwire, noAudit), "aba doctor --fix")
		default:
			d := fmt.Sprintf("%d active", total)
			if retired > 0 {
				d += fmt.Sprintf(", %d retired (you installed the real app)", retired)
			}
			if !admin {
				d += verifyHint
			}
			add(OK, "Baits", d, "")
		}
		// Baits macOS or Windows didn't let ABA plant yet (baits.Wait): not
		// counted above, they don't exist. A warning when the person can do
		// something about it (its fix is only shown then).
		if names := baits.WaitingNames(st); len(names) > 0 {
			why, fix := waitingWhy(cfg, st)
			l := Note
			if fix != "" {
				l = Warning
			}
			add(l, "Baits waiting", fmt.Sprintf("%d not planted yet (%s): %s", len(names), strings.Join(names, ", "), why), fix)
		}

		// Recent files.
		idx := baits.Index(st)
		recent := recentFolder(cfg.User)
		// (Read through handles, never through a junction or link: see
		// baits.CleanRecent.)
		n := len(baits.RecentToBaits(cfg.User, idx))
		if recent == "" {
			// nothing of the kind on this system
		} else if n > 0 {
			add(Warning, "Recent files", fmt.Sprintf("%d shortcut(s) point at baits; apps like Copilot read these", n), "aba doctor --fix")
		} else {
			add(OK, "Recent files", "no shortcuts to baits", "")
		}

		// Active responses.
		if st.Isolation != nil {
			add(Warning, "Network", platform.Capital(platform.PC)+" is isolated since "+st.Isolation.Since.Format("Jan 2 15:04"), "aba release")
		}
		if len(st.Frozen) > 0 {
			add(Warning, "Frozen processes", fmt.Sprintf("%d still frozen", len(st.Frozen)), "aba alerts")
		}
	}

	// Sync / backup software that reads files.
	if snap, err := procinfo.Snapshot(); err == nil {
		seen := map[string]bool{}
		for _, e := range snap {
			if name, ok := syncTools[strings.ToLower(e.Exe)]; ok && name != "" && !seen[name] {
				seen[name] = true
			}
		}
		if len(seen) > 0 {
			var names []string
			for n := range seen {
				names = append(names, n)
			}
			synced := ""
			for _, d := range []string{cfg.User.Desktop, cfg.User.Documents} {
				if strings.Contains(strings.ToLower(d), "onedrive") {
					synced = " Your " + filepath.Base(d) + " folder is synced by OneDrive, so OneDrive will read baits there."
				}
			}
			add(Note, "Sync & backup", strings.Join(names, ", ")+" running: if they trip baits, learning mode suggests an ignore rule."+synced, "aba learn")
		}
	}

	// Notifications.
	if cfg.Learning(time.Now()) {
		add(Note, "Learning mode", Until(cfg.LearningUntil)+": only critical readers are stopped, the rest just raise an alert", "aba learn")
	}
	checkTraps(cfg, add)
	checkNetShield(cfg, add)
	checkUndo(cfg, st, add)
	if admin {
		if sec, err := config.LoadSecrets(); err == nil {
			if why := sec.Phone.SendProblem(); sec.Phone.Enabled() && why != "" {
				add(Warning, "Phone alerts", why, "aba phone")
			} else if sec.Phone.Enabled() {
				add(OK, "Phone alerts", sec.Phone.Describe(), "aba phone test")
			} else {
				add(Note, "Phone alerts", "off", "aba configure")
			}
		}
	}
	return out
}

// checkTraps: the clipboard bait and the miner trap, where they exist.
func checkTraps(cfg *config.Config, add func(l Level, name, detail, fix string)) {
	if runtime.GOOS == "windows" {
		if cfg.ClipboardBait {
			add(OK, "Clipboard bait", "on: clippers are caught", "")
		} else {
			add(Note, "Clipboard bait", "off", "aba clipboard on")
		}
	}
	if !minertrap.Supported() {
		return
	}
	n, err := minertrap.Installed()
	_, listErr := minertrap.LoadPools()
	want := minertrap.Expected()
	switch {
	case err != nil:
		add(Warning, "Miner trap", "can't read the redirect: "+err.Error(), "")
	case cfg.MinerTrap && listErr != nil:
		add(Warning, "Miner trap", fmt.Sprintf("on, but %v. The service fetches it again every hour; ABA-Setup.exe brings it too", listErr), "")
	case cfg.MinerTrap && n == want:
		add(OK, "Miner trap", fmt.Sprintf("on: %d mining pools' names lead to ABA's fake pool", len(minertrap.Pools())), "")
	case cfg.MinerTrap:
		add(Warning, "Miner trap", fmt.Sprintf("on, but the redirect isn't fully in place (%d of %d rules): the service puts it back within a minute", n, want), "aba doctor --fix")
	case n > 0:
		add(Warning, "Miner trap", fmt.Sprintf("off, but %d of its redirect rules are left", n), "aba miners off")
	default:
		add(Note, "Miner trap", "off", "aba miners on")
	}
}

func serviceRunning() bool { st, err := svcctl.Status(); return err == nil && st == svcctl.Running }

// checkNetShield: on and switched in, or off and nothing of it left.
func checkNetShield(cfg *config.Config, add func(l Level, name, detail, fix string)) {
	if !netshield.Supported() {
		return
	}
	engaged, _ := netshield.Engaged()
	ns := cfg.NetShield
	switch {
	case !ns.On && engaged:
		add(Warning, "NetShield", "off, but its DNS setting is still in place", "aba doctor --fix")
	case !ns.On:
		add(Note, "NetShield", "off", "aba netshield on")
	case ns.Paused(time.Now()):
		add(Note, "NetShield", "paused until "+ns.PausedUntil.Local().Format("15:04"), "aba netshield pause off")
	case !serviceRunning():
		add(Warning, "NetShield", "on, but ABA's service isn't running: lookups go straight to your DNS servers, unfiltered, until it is", "aba doctor --fix")
	case !engaged:
		why := "the service switches it in once its lists are downloaded and it answers"
		if c := netshield.Conflict(); c != "" {
			why = c
		}
		add(Warning, "NetShield", "on, but not filtering: "+why, "")
	default:
		add(OK, "NetShield", "on: lookups go through it; "+netshield.FailOpenGuard(), "")
	}
}

// checkUndo: ransomware undo on, with a recent copy and room for the next.
func checkUndo(cfg *config.Config, st *config.State, add func(l Level, name, detail, fix string)) {
	us := undo.StatusOf(undo.Sys(), cfg, st, time.Now())
	switch {
	case !us.Supported:
		return
	case !us.On && us.Copies > 0:
		left := fmt.Sprintf("off; ABA's %d copies are left to age out", us.Copies)
		if us.Copies == 1 {
			left = "off; ABA's copy is left to age out"
		}
		add(Note, "Ransomware undo", left, "aba undo on")
	case !us.On:
		add(Note, "Ransomware undo", "off", "aba undo on")
	case undo.ServiceProblem() != "":
		add(Problem, "Ransomware undo", "on, but "+undo.ServiceProblem(), "")
	case us.Problem != "":
		add(Warning, "Ransomware undo", "on, but "+us.Problem, "aba doctor --fix")
	case us.Warn != "":
		add(Warning, "Ransomware undo", "on, but "+us.Warn, "")
	case us.Copies == 0:
		add(Note, "Ransomware undo", "on; the first copy is being taken", "aba undo now")
	default:
		add(OK, "Ransomware undo", fmt.Sprintf("on: %d copies, the newest from %s", us.Copies, us.Newest.Local().Format("Mon 15:04")), "")
	}
	for _, n := range us.Notes {
		add(Note, "Ransomware undo", n, "")
	}
}

// Until is duplicated from ui to keep this package UI-free.
func Until(t time.Time) string {
	d := time.Until(t)
	if d > 48*time.Hour {
		return fmt.Sprintf("%d days left", int(d.Hours()/24+0.5))
	}
	return fmt.Sprintf("%dh left", int(d.Hours())+1)
}

// Fix repairs what it can (admin).
func Fix() []string {
	var did []string
	did = append(did, fixDetection()...)
	cfg, err := config.LoadConfig()
	if err != nil {
		return did
	}
	if st, err := config.LoadState(); err == nil {
		if r := baits.CleanRecent(cfg.User, baits.Index(st)); len(r) > 0 {
			did = append(did, fmt.Sprintf("removed %d Recent-files shortcut(s) to baits", len(r)))
		}
	}
	if minertrap.Supported() {
		if _, err := minertrap.LoadPools(); cfg.MinerTrap && err != nil {
			did = append(did, "could not check the miner trap's redirect: "+err.Error())
		} else if cfg.MinerTrap {
			if changed, err := minertrap.Apply(); err != nil {
				did = append(did, "could not put the miner trap's redirect back: "+err.Error())
			} else if changed {
				did = append(did, "put the miner trap's redirect back")
			}
		} else if n, _ := minertrap.Remove(); n > 0 {
			did = append(did, fmt.Sprintf("removed %d redirect rule(s) the miner trap left", n))
		}
	}
	// Ransomware undo on with no recent copy: one now.
	if cfg.Undo.On && undo.Sys().Supported() == nil {
		st, _ := config.LoadState()
		if us := undo.StatusOf(undo.Sys(), cfg, st, time.Now()); us.Problem != "" && undo.ServiceProblem() == "" {
			if made, _, err := undo.Take(undo.Sys(), cfg, time.Now()); err != nil {
				did = append(did, "could not take a copy for ransomware undo: "+err.Error())
			} else if len(made) > 0 {
				did = append(did, "took a copy for ransomware undo")
			}
		}
	}
	// The "ABA isn't running" warning: only for an installed service (after
	// an uninstall that kept the data, it isn't to come back).
	if st, _ := svcctl.Status(); st != svcctl.NotInstalled {
		if changed, err := watchdog.Ensure(); err != nil {
			did = append(did, "could not set up the \"ABA isn't running\" warning: "+err.Error())
		} else if changed {
			did = append(did, "set up the \"ABA isn't running\" warning")
		}
	}
	// NetShield's setting off while NetShield is: the service puts it in
	// itself when it's on (only it knows when its resolver answers).
	if !cfg.NetShield.On {
		if removed, _ := netshield.Disengage(); removed {
			did = append(did, "took out the DNS setting NetShield left")
		}
	}
	// The service set to run something other than ABA's own program (only an
	// administrator can do that): put ABA's back, then restart it on it.
	if s, _ := svcctl.Status(); s != svcctl.NotInstalled {
		if prog, err := svcctl.Program(); err == nil && prog != "" && !paths.Same(prog, paths.InstalledService()) {
			if _, err := os.Stat(paths.InstalledService()); err != nil {
				did = append(did, "the service runs "+prog+", and ABA's own program is missing: run `aba install`")
			} else if err := svcctl.InstallOrUpdate(paths.InstalledService()); err != nil {
				did = append(did, "could not set the service back to ABA's program: "+err.Error())
			} else {
				did = append(did, "set the service back to "+paths.InstalledService()+" (it ran "+prog+")")
				svcctl.Stop()
			}
		}
	}
	if s, _ := svcctl.Status(); s != svcctl.Running {
		if err := svcctl.Start(); err != nil {
			did = append(did, "could not start the service: "+err.Error())
		} else {
			did = append(did, "service started")
		}
	}
	return did
}
