// Package defblind is the "Defender went blind" tripwire (Windows): the few
// changes only an administrator can make, that people almost never make on
// a home PC, and that stealers and their loaders make right after they get
// administrator rights:
//
//   - a Defender exclusion added (a folder, a program, a file type or an
//     address Defender no longer looks at: where the malware lives);
//   - part of Defender's protection switched off (real-time protection,
//     behaviour monitoring, cloud protection), or an attempt at it that
//     Tamper Protection blocked;
//   - the browser policy that switches Chrome's, Edge's or Brave's
//     App-Bound Encryption off (what keeps other programs from decrypting
//     the browser's cookies and passwords);
//   - a program or DLL that isn't the browser maker's put into the browser's
//     own install folder (how stealers get past that same protection: it
//     only lets the browser's own folder in).
//
// Defender doesn't tell you about any of these on a home PC: exclusions
// aren't covered by Tamper Protection, and the rest happens quietly. So ABA
// watches for them, finds the program that made the change, and the engine
// judges that program (package classify, Changer): one nothing vouches for
// is frozen and the change is undone; one that looks like you or a signed
// app is only told.
//
// How each is noticed, and how its writer is found:
//
//   - Exclusions and Defender's settings: Defender's own event log
//     (Microsoft-Windows-Windows Defender/Operational, events 5007 and 5013).
//     Defender logs them as itself; the program that asked is the WMI client
//     that called MSFT_MpPreference (Add-MpPreference, Set-MpPreference and
//     WMI directly all go that way), which Windows' WMI-Activity event
//     tracing names with its process ID and start time (event 11; ABA's one
//     tracing session, package netrec, carries it).
//   - Policies (Defender's and the browsers'): a change notice on
//     HKLM\SOFTWARE\Policies, and an audit rule on that key, so the Security
//     log names the program that wrote the value (event 4657).
//   - The browsers' install folders: a change notice on each, the file's
//     signature checked, and an audit rule there, so the Security log names
//     the program that made the file (event 4663).
package defblind

import (
	"strings"
	"time"
)

// Kind is what kind of change it is.
type Kind string

const (
	KindExclusion   Kind = "exclusion"    // a Defender exclusion added
	KindProtection  Kind = "protection"   // part of Defender's protection switched off (or tried)
	KindABE         Kind = "abe"          // a browser's App-Bound Encryption switched off by policy
	KindBrowserFile Kind = "browser-file" // a program that isn't the browser maker's, in its install folder
)

// Change is one change ABA saw.
type Change struct {
	Kind Kind
	At   time.Time
	// Key says which setting or file it is, the same way for every report
	// of the same change (Defender's log and the policy watch may both see
	// it): "exclusion path c:\evil", "policy hklm\...\disablerealtimemonitoring".
	Key string
	// Target is what it's about: the excluded folder, program, file type or
	// address; the setting; the browser; the file.
	Target string
	// What is the change in a few words, for the alert: "added a Defender
	// exclusion for the folder C:\evil".
	What string
	// Setting is where Windows keeps it (a registry value), or the file.
	Setting string
	// Blocked: Defender's Tamper Protection blocked (or ignored) it, so it
	// didn't take effect. The attempt is still the evidence.
	Blocked bool
	// Policy: made through a policy value (HKLM\SOFTWARE\Policies), which
	// ABA undoes by deleting that value. Otherwise through Defender's own
	// settings (MSFT_MpPreference), or a file.
	Policy bool
	// ExclusionType is which list an exclusion is on: "Path", "Process",
	// "Extension" or "IpAddress".
	ExclusionType string
	// Browser is the browser it's about (KindABE, KindBrowserFile).
	Browser string
	// Signature says what the file's signature is (KindBrowserFile).
	Signature string
}

// Strong reports whether nothing legitimate on a home PC makes this change
// (switching a browser's App-Bound Encryption off, putting a file nothing
// vouches for into its install folder): a change ABA can't tie to a program
// is still a critical alert. An exclusion or a protection switch is
// something people and some apps do on purpose.
func (c Change) Strong() bool { return c.Kind == KindABE || c.Kind == KindBrowserFile }

// Wide reports whether an exclusion takes in a whole drive, all of a
// person's programs' data or the places downloads land: Defender stops
// looking at nearly everything new.
func Wide(target string) bool {
	t := strings.TrimRight(strings.ToLower(strings.TrimSpace(target)), `\/`)
	if len(t) <= 2 && strings.HasSuffix(t, ":") || t == "" || t == "*" {
		return true
	}
	for _, w := range []string{`%temp%`, `%tmp%`, `%appdata%`, `%localappdata%`, `%userprofile%`, `%programdata%`, `%public%`,
		`\appdata`, `\appdata\local`, `\appdata\roaming`, `\appdata\local\temp`, `\downloads`, `\desktop`, `\users`,
		`c:\programdata`, `c:\windows\temp`, `c:\users\public`} {
		if t == w || strings.HasSuffix(t, w) {
			return true
		}
	}
	return false
}

// exclusionWords are the words for each exclusion list.
var exclusionWords = map[string]string{
	"paths":       "the folder or file",
	"processes":   "the program",
	"extensions":  "files ending in",
	"ipaddresses": "the network address",
	// (Temporary paths are Defender's own, during an update: never reported.)
}

// exclusionType is the list's name in Defender's settings
// (MSFT_MpPreference's ExclusionPath, ExclusionProcess, …).
var exclusionType = map[string]string{
	"paths": "Path", "processes": "Process", "extensions": "Extension", "ipaddresses": "IpAddress",
}

// exclusionChange is the Change for an exclusion added to list (Paths,
// Processes, Extensions, IpAddresses) for target.
func exclusionChange(list, target, setting string, policy bool, at time.Time) (Change, bool) {
	l := strings.ToLower(list)
	words, ok := exclusionWords[l]
	if !ok || strings.TrimSpace(target) == "" {
		return Change{}, false
	}
	what := "added a Defender exclusion for " + words + " " + target
	if l == "extensions" {
		what = "added a Defender exclusion for " + words + " ." + strings.TrimPrefix(target, ".")
	}
	if policy {
		what += " (as a policy)"
	}
	return Change{Kind: KindExclusion, At: at, Key: "exclusion " + l + " " + strings.ToLower(target), Target: target,
		What: what, Setting: setting, Policy: policy, ExclusionType: exclusionType[l]}, true
}

// protections are Defender's settings that switch part of it off, by the
// value name Windows keeps them under (in its own key or as a policy), and
// the value that means off.
var protections = map[string]struct {
	words string
	off   uint64
}{
	"disablerealtimemonitoring":   {"real-time protection", 1},
	"disablebehaviormonitoring":   {"behaviour monitoring", 1},
	"disableioavprotection":       {"the scanning of downloads and attachments", 1},
	"disableonaccessprotection":   {"on-access scanning", 1},
	"disablescanonrealtimeenable": {"the scan of files as they open", 1},
	"disablescriptscanning":       {"script scanning", 1},
	"disableantispyware":          {"Microsoft Defender Antivirus", 1},
	"disableantivirus":            {"Microsoft Defender Antivirus", 1},
	"spynetreporting":             {"cloud-delivered protection", 0},
	"mapsreporting":               {"cloud-delivered protection", 0},
}

// protectionChange is the Change for a protection setting name set to
// value (blocked: Tamper Protection stopped it; value is then unknown, -1).
func protectionChange(name string, value int64, setting string, policy, blocked bool, at time.Time) (Change, bool) {
	p, ok := protections[strings.ToLower(name)]
	if !ok {
		return Change{}, false
	}
	if !blocked && (value < 0 || uint64(value) != p.off) {
		return Change{}, false // switched on again, or to something else
	}
	what := "switched off Defender's " + p.words
	if strings.HasPrefix(p.words, "Microsoft") {
		what = "switched off " + p.words
	}
	if policy {
		what += " (as a policy)"
	}
	if blocked {
		what = "tried to switch off Defender's " + p.words + "; Tamper Protection blocked it"
		if strings.HasPrefix(p.words, "Microsoft") {
			what = "tried to switch off " + p.words + "; Tamper Protection blocked it"
		}
	}
	key := "protection " + strings.ToLower(name)
	if policy {
		key = "policy " + strings.ToLower(setting)
	}
	return Change{Kind: KindProtection, At: at, Key: key, Target: p.words, What: what, Setting: setting, Policy: policy, Blocked: blocked}, true
}
