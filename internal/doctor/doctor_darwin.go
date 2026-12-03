package doctor

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// checkDetection checks what macOS needs for bait opens to be noticed: the
// service has Full Disk Access and eslogger runs. That's only known inside
// the service, so what it last recorded is shown, and whether it's watching
// right now.
//
// Also whether the flight recorder could read its list of your real stores
// (only macOS builds read it from data: see baits/storelist.go).
func checkDetection(admin bool, st *config.State, add func(l Level, name, detail, fix string)) {
	if err := baits.StoreListErr(); err != nil {
		add(Problem, "Flight recorder", err.Error()+": it only watches the real files a bait stands in for, not your browsers' other secrets, keychain or keys. Install ABA again to repair", "")
	}
	const fix = "System Settings > Privacy & Security > Full Disk Access: switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service; `sudo aba doctor --fix` opens it)"
	seen := false
	if st != nil {
		for _, h := range st.Health {
			if h.Name != "Watching baits" && h.Name != "Finder copies" {
				continue
			}
			seen = seen || h.Name == "Watching baits"
			l := OK
			switch {
			case h.OK:
			case h.Name == "Finder copies":
				l = Warning
			default:
				l = Problem
			}
			hint := ""
			if !h.OK && h.Name == "Watching baits" {
				hint = fix
			}
			add(l, h.Name, h.Detail+" (as of the service's last check)", hint)
		}
	}
	if seen {
		return
	}
	if svcctl.Watching() {
		add(OK, "Watching baits", "on; the service hasn't reported its check yet", "")
	} else if s, _ := svcctl.Status(); s == svcctl.Running {
		add(Problem, "Watching baits", "the service runs but isn't watching the baits: it most likely lacks Full Disk Access", fix)
	}
}

// fixDetection opens Full Disk Access for the person at the screen: only
// they can switch it on.
func fixDetection() []string {
	if svcctl.Watching() {
		return nil
	}
	if err := svcctl.OpenFullDiskAccess(); err != nil {
		return []string{"couldn't open Full Disk Access (" + err.Error() + "): open System Settings > Privacy & Security > Full Disk Access and switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service)"}
	}
	svcctl.Send(svcctl.CheckNow)
	return []string{"opened Full Disk Access in System Settings: switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service)"}
}

// syncTools are sync and backup programs (process name, lowercase -> product):
// software that legitimately reads the files in your folders.
var syncTools = map[string]string{
	"dropbox": "Dropbox", "google drive": "Google Drive", "onedrive": "OneDrive", "box": "Box", "megaclient": "MEGA",
	"pcloud drive": "pCloud", "syncthing": "Syncthing", "resilio sync": "Resilio Sync", "nextcloud": "Nextcloud",
	"arq": "Arq", "arqagent": "Arq", "bztransmit": "Backblaze", "bzfilelist": "Backblaze", "crashplanservice": "CrashPlan",
	"carbon copy cloner": "Carbon Copy Cloner", "superduper!": "SuperDuper!", "chronosync": "ChronoSync",
	"rclone": "rclone", "restic": "restic", "borg": "Borg", "kopia": "Kopia", "backupd": "Time Machine",
}

// What the baits check says about the tripwire on each file. On macOS there's
// nothing on the file itself: eslogger reports every open, and the service
// picks out the baits. So there's nothing more for an administrator to check.
const (
	lostTripwire = "%d file(s) aren't watched"
	verifyHint   = ""
)

// recentFolder: macOS keeps the files you opened in its own lists, not as
// shortcut files, so there's nothing of that kind to check.
func recentFolder(u config.UserInfo) string { return "" }

// checkAppControl: nothing here refuses programs the way Windows' Smart App
// Control does.
func checkAppControl(running bool, add func(l Level, name, detail, fix string)) {}

// waitingWhy says why the baits in the "Baits waiting" check aren't planted
// yet, and what lets ABA plant them: Full Disk Access, unless the service
// has it already (then it's up to macOS: the service keeps trying).
func waitingWhy(*config.Config, *config.State) (why, fix string) {
	if svcctl.Watching() {
		return "macOS still doesn't let ABA make their folders, even with Full Disk Access. ABA tries again every 5 minutes", ""
	}
	return "macOS didn't let ABA make their folders. ABA plants them by itself once it has Full Disk Access",
		"System Settings > Privacy & Security > Full Disk Access: switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service)"
}
