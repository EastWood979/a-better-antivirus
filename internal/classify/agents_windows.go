package classify

// Coding agents on Windows (see agents.go).
//
// An agent is known by its Authenticode signature: the certificate's name,
// exactly, signed into the program itself (not through a Windows catalog),
// the program's file name, and, for every one whose program carries it, the
// product name in its version information, which the signature covers too.
// (Microsoft signs VS Code, and also PowerShell and dotnet.exe; Google and
// Anysphere ship signed Node.js and helpers: a copy of one of those renamed
// Code.exe has the right certificate and name, not the right product.)
// Checked on the publishers' own downloads:
//
//   - Anthropic, PBC: Claude Code (claude.exe, "Claude Code"); the Claude
//     app (claude.exe, "Claude"; not downloadable from here, not checked).
//   - OpenAI OpCo, LLC: codex.exe (npm's @openai/codex-win32-*; it has no
//     version information).
//   - Microsoft Corporation: VS Code (Code.exe, "Visual Studio Code").
//   - Anysphere, Inc.: Cursor (Cursor.exe, "Cursor"; the installer is signed
//     so, the program's own product name is VS Code's naming, unchecked).
//   - Exafunction, Inc.: Windsurf, now Devin (Devin.exe or Windsurf.exe).
//   - Google LLC: Antigravity (Antigravity.exe, "Antigravity"; Antigravity
//     IDE.exe). Antigravity.exe 2.37 comes unsigned in its own installer:
//     until Google signs it, it isn't recognized.
//   - T3 Tools Inc: T3 Code ("T3 Code (Beta).exe").
//   - Zed Industries Inc: Zed (Zed.exe, "Zed"; installer checked).
//
// Windows doesn't keep a chain of who started what the way macOS and Linux
// let ABA see it, so this file walks the running ancestors of the reader
// (Classifier.Ancestors) and checks each one's signature (Classifier.Verify).

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

type winAgent struct {
	name     string
	signer   string   // the certificate's name (case and spacing aside)
	exes     []string // file names, lowercase
	products []string // product names in its version information; nil: it has none
	cli      bool     // run from a terminal or by an app (see startedByPerson)
}

var winAgents = []winAgent{
	{"Claude Code", "anthropic, pbc", []string{"claude.exe"}, []string{"Claude Code"}, true},
	{"Claude", "anthropic, pbc", []string{"claude.exe"}, []string{"Claude"}, false},
	{"Codex", "openai opco, llc", []string{"codex.exe"}, nil, true},
	{"VS Code", "microsoft corporation", []string{"code.exe", "code - insiders.exe"}, []string{"Visual Studio Code", "Visual Studio Code - Insiders"}, false},
	{"Cursor", "anysphere, inc.", []string{"cursor.exe"}, []string{"Cursor"}, false},
	{"Windsurf", "exafunction, inc.", []string{"devin.exe", "windsurf.exe"}, []string{"Devin", "Windsurf"}, false},
	{"Antigravity", "google llc", []string{"antigravity.exe", "antigravity ide.exe"}, []string{"Antigravity", "Antigravity IDE"}, false},
	{"T3 Code", "t3 tools inc", []string{"t3 code (beta).exe", "t3 code.exe"}, []string{"T3 Code (Beta)", "T3 Code"}, false},
	{"Zed", "zed industries inc", []string{"zed.exe"}, []string{"Zed"}, false},
}

// agentExe: the file names of every agent's program, for a quick look
// before any signature is checked.
var agentExe = func() map[string]bool {
	m := map[string]bool{}
	for _, a := range winAgents {
		for _, e := range a.exes {
			m[e] = true
		}
	}
	return m
}()

// Windows' consoles and shells that an agent runs commands through (and
// Git's bash, which Claude Code uses): how they got their commands is
// looked at (see shellRun).
var (
	winShells   = set("cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe")
	winConsoles = set("conhost.exe", "openconsole.exe")
	// Windows programs that never serve an agent: they run scripts and
	// code in ways a command line doesn't show (see lolbins).
	neverServes = set("wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe",
		"installutil.exe", "regasm.exe", "regsvcs.exe", "certutil.exe", "bitsadmin.exe", "cmstp.exe", "wmic.exe",
		"msxsl.exe", "hh.exe", "pcalua.exe", "scriptrunner.exe", "msdt.exe", "mavinject.exe", "applaunch.exe",
		"vbc.exe", "csc.exe", "jsc.exe", "aspnet_compiler.exe", "addinprocess.exe", "addinprocess32.exe",
		"addinutil.exe", "cvtres.exe", "caspol.exe", "ilasm.exe", "ieexec.exe", "wsl.exe", "forfiles.exe")
	// What runs scheduled tasks and services: a command-line agent they
	// start was started in the background, not by you.
	serviceHosts = set("svchost.exe", "services.exe", "taskhostw.exe", "taskeng.exe", "wmiprvse.exe", "wininit.exe",
		"winlogon.exe", "smss.exe", "lsass.exe", "runtimebroker.exe")
	// Where you type commands: a shell you type into is started by one.
	terminalHosts = set("windowsterminal.exe", "openconsole.exe", "conhost.exe", "explorer.exe")
	// Git for Windows' folders, whose bash and tools Claude Code uses.
	gitDirs = []string{`\git\usr\bin\`, `\git\bin\`, `\git\mingw64\bin\`, `\git\cmd\`}
)

// winLink is the reader or one of its running ancestors.
type winLink struct {
	pid   uint32
	image string
	name  string // lowercase file name
	loc   location
	sig   provenance.Result
	args  []string
	agent *winAgent
}

// How a shell got its commands.
const (
	runUnknown     = iota // can't tell
	runGiven              // on its command line: whoever started it wrote them
	runScript             // a script file (shellRun's path)
	runInteractive        // typed (or fed) into it
)

// shellRun says how a shell started with args gets its commands.
func shellRun(name string, args []string) (how int, script string) {
	if len(args) == 0 {
		return runUnknown, ""
	}
	rest := args[1:]
	switch name {
	case "cmd.exe":
		for i, a := range rest {
			l := strings.ToLower(a)
			if l == "/c" || l == "/k" || l == "/r" {
				cmd := strings.Join(rest[i+1:], " ")
				if f := SplitCommandLine(strings.Trim(strings.TrimSpace(cmd), `"`)); len(f) > 0 {
					first := strings.ToLower(f[0])
					if strings.HasSuffix(first, ".bat") || strings.HasSuffix(first, ".cmd") {
						return runScript, f[0]
					}
				}
				return runGiven, ""
			}
			if strings.HasPrefix(l, "/c") || strings.HasPrefix(l, "/k") {
				return runGiven, "" // (/c"…": the command right after it)
			}
		}
		return runInteractive, ""
	case "powershell.exe", "pwsh.exe":
		for i := 0; i < len(rest); i++ {
			l := strings.ToLower(rest[i])
			switch {
			case l == "-file" || l == "-f":
				if i+1 < len(rest) {
					return runScript, rest[i+1]
				}
				return runUnknown, ""
			case l == "-command" || l == "-c" || l == "-encodedcommand" || l == "-ec" || l == "-e" || strings.HasPrefix(l, "-enc"):
				if i+1 < len(rest) && rest[i+1] == "-" {
					return runUnknown, "" // (commands read from its input)
				}
				return runGiven, ""
			case l == "-executionpolicy" || l == "-ep" || l == "-windowstyle" || l == "-w" || l == "-inputformat" ||
				l == "-outputformat" || l == "-workingdirectory" || l == "-wd" || l == "-configurationname" || l == "-settingsfile":
				i++
			case strings.HasPrefix(l, "-"):
			default:
				if strings.HasSuffix(l, ".ps1") {
					return runScript, rest[i]
				}
				return runGiven, "" // (the rest is a command)
			}
		}
		return runInteractive, ""
	case "bash.exe", "sh.exe":
		return shellArgs(args)
	}
	return runUnknown, ""
}

// shellArgs reads a POSIX shell's command line (Git's bash): its script, or
// whether it was handed a command.
func shellArgs(args []string) (how int, script string) {
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if i+1 < len(args) {
				return runScript, args[i+1]
			}
			return runInteractive, ""
		case a == "--rcfile" || a == "--init-file":
			return runUnknown, "" // (a file of commands by another name)
		case a == "-o" || a == "+o" || a == "-O" || a == "+O":
			i++
		case strings.HasPrefix(a, "--") || a == "-":
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			if a[0] == '-' && strings.ContainsRune(a[1:], 'c') {
				return runGiven, ""
			}
		default:
			return runScript, a
		}
	}
	return runInteractive, ""
}

// winChain is the reader (pid, image; its signature sig if known) and its
// running ancestors, parent first after it, each with its signature and
// command line. ok false: none of them could be an agent, or one of them
// can't be seen.
func (c *Classifier) winChain(pid uint32, image string, sig *provenance.Result) ([]winLink, bool) {
	if c.Ancestors == nil || c.Verify == nil || c.CommandLine == nil || image == "" {
		return nil, false
	}
	links := []winLink{{pid: pid, image: image}}
	for _, a := range c.Ancestors(pid) {
		// (Only the running ones: trust is read off each one's command line,
		// and one that has exited has none, its PID perhaps someone else's.)
		if a.Image == "" || !strings.Contains(a.Image, `\`) || a.Exited {
			break
		}
		links = append(links, winLink{pid: a.PID, image: a.Image})
	}
	maybe := false
	for i := range links {
		l := &links[i]
		l.name = strings.ToLower(filepath.Base(l.image))
		maybe = maybe || agentExe[l.name] || l.name == "node.exe"
	}
	if !maybe {
		return nil, false
	}
	for i := range links {
		l := &links[i]
		l.loc = c.Env.locate(l.image, l.pid)
		if i == 0 && sig != nil {
			l.sig = *sig
		} else {
			l.sig = c.Verify(l.image)
		}
		l.args = SplitCommandLine(c.CommandLine(l.pid))
		l.agent = c.winAgentOf(l)
	}
	return links, true
}

// winAgentOf is the agent l's program is, if it's one.
func (c *Classifier) winAgentOf(l *winLink) *winAgent {
	if !agentExe[l.name] || !l.sig.Valid || l.sig.Catalog {
		return nil
	}
	signer := strings.Join(strings.Fields(strings.ToLower(l.sig.Signer)), " ")
	for i := range winAgents {
		a := &winAgents[i]
		if a.signer != signer || !contains(a.exes, l.name) {
			continue
		}
		if a.products != nil {
			if c.Product == nil || !containsExact(a.products, strings.TrimSpace(c.Product(l.image))) {
				continue
			}
		}
		return a
	}
	return nil
}

func containsExact(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// winOS: part of Windows (Microsoft's signature, in the Windows folder) or
// PowerShell 7 (Microsoft's, wherever it is).
func (l *winLink) winOS() bool {
	return l.sig.Valid && osVendor(l.sig.Signer) && (l.loc == locSystem || l.name == "pwsh.exe" || l.name == "openconsole.exe")
}

// git: Git for Windows' programs, signed.
func (l *winLink) git() bool {
	p := strings.ToLower(l.image)
	for _, d := range gitDirs {
		if strings.Contains(p, d) {
			return l.sig.Valid
		}
	}
	return false
}

// shell: one of the shells or consoles commands go through, the genuine one.
func (l *winLink) shell() bool {
	return (winShells[l.name] || winConsoles[l.name]) && (l.winOS() || l.git())
}

// scriptOK: a script only an administrator, or the agent's own install, can
// have put there.
func (c *Classifier) scriptOK(script string, roots ...string) bool {
	if script == "" || !filepath.IsAbs(script) {
		return false // (relative to a folder ABA can't see here)
	}
	if c.Env.locate(script, 1) != locUserWritable {
		return true
	}
	for _, r := range roots {
		if r != "" && strings.HasPrefix(strings.ToLower(script), strings.ToLower(r)) {
			return true
		}
	}
	return false
}

// root is the folder an agent's program is in (with a separator at the end).
func (l *winLink) root() string { return filepath.Dir(l.image) + `\` }

// serves reports whether links[i], between the agent at links[ai] and the
// read, is only the agent's hands: the agent's own programs, Windows' own
// tools, or a shell running a command it was given (or the agent's own
// terminal).
func (c *Classifier) serves(links []winLink, i, ai int, pkgDir string) bool {
	l := &links[i]
	if pkgDir != "" && strings.HasPrefix(strings.ToLower(l.image), strings.ToLower(pkgDir)) {
		return true
	}
	if !l.sig.Valid || neverServes[l.name] {
		return false
	}
	var ag *winLink
	if ai >= 0 {
		ag = &links[ai]
	}
	if ag != nil && l.agent == nil && strings.EqualFold(l.sig.Signer, ag.sig.Signer) && !l.sig.Catalog && !runtimes[l.name] && !lolbins[l.name] {
		return true // its own helper (Cursor's sandbox, Codex's command runner)
	}
	if winShells[l.name] {
		if !l.shell() {
			return false
		}
		how, script := shellRun(l.name, l.args)
		switch how {
		case runGiven:
			return true
		case runScript:
			roots := []string{pkgDir}
			if ag != nil {
				roots = append(roots, ag.root())
			}
			return c.scriptOK(script, roots...)
		case runInteractive:
			// The agent's own terminal (through a console), not a shell
			// something pipes commands into.
			for j := i + 1; j < len(links); j++ {
				if winConsoles[links[j].name] && links[j].shell() {
					continue
				}
				return links[j].agent != nil || (pkgDir != "" && links[j].name == "node.exe")
			}
		}
		return false
	}
	if winConsoles[l.name] {
		return l.shell()
	}
	if runtimes[l.name] {
		return false // (a script or module of a project's: not the agent)
	}
	return l.winOS() || l.git()
}

// aboveOK reports whether links[j], above an agent, is vouched for: signed,
// or where only an administrator can put programs, not running a script
// from a folder anything running as you can change, and not one of the
// Windows programs that run code a command line doesn't show.
func (c *Classifier) aboveOK(l *winLink) bool {
	if neverServes[l.name] {
		return false
	}
	if !l.sig.Valid && l.loc == locUserWritable {
		return false
	}
	if winShells[l.name] {
		if how, script := shellRun(l.name, l.args); how == runScript && !c.scriptOK(script) {
			return false
		}
	}
	if runtimes[l.name] {
		return false // (a script started the agent)
	}
	return true
}

// startedByPerson reports whether the command-line agent at links[ai] was
// started by you (in a terminal, from Explorer) or by another agent (an
// editor), not in the background (a scheduled task, a service), by a one-off
// command (a "Run" box command, a shortcut) nor by any other app (one of
// those could be malware with a signature of its own, borrowing the agent's
// trust).
func (c *Classifier) startedByPerson(links []winLink, ai int) bool {
	given := false
	for j := ai + 1; j < len(links); j++ {
		l := &links[j]
		switch {
		case l.agent != nil:
			return true
		case winConsoles[l.name] && l.shell():
			continue
		case winShells[l.name] && l.shell():
			if how, _ := shellRun(l.name, l.args); how != runInteractive {
				given = true
			}
			continue
		case serviceHosts[l.name] && l.winOS():
			return false
		}
		return !given && (l.winOS() || l.terminal())
	}
	return false
}

// terminal: Windows' own terminals and Explorer, Microsoft's.
func (l *winLink) terminal() bool {
	return terminalHosts[l.name] && l.sig.Valid && osVendor(l.sig.Signer)
}

// winForeign says why an agent's process runs code it wasn't shipped with
// (see takeover), "" if it doesn't.
func (c *Classifier) winForeign(l *winLink) string {
	var env []string
	if c.Environ != nil {
		env = c.Environ(l.pid)
	}
	root := strings.ToLower(l.root())
	own := func(p string) bool { return strings.HasPrefix(strings.ToLower(p), root) }
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return `?\` + p // (relative to a folder ABA can't see here: not the agent's own)
	}
	return takeover(l.args, env, own, abs)
}

// byAgent is the verdict for a read with a coding agent behind it (see
// agents.go). ok false: there's none, or the read is judged as before.
func (c *Classifier) byAgent(image string, pid uint32, sig *provenance.Result) (Verdict, bool) {
	links, ok := c.winChain(pid, image, sig)
	if !ok {
		return Verdict{}, false
	}
	if v, ok := c.signedAgent(links); ok {
		return v, true
	}
	return c.npmAgent(links)
}

func (c *Classifier) signedAgent(links []winLink) (Verdict, bool) {
	ai := -1
	for i := range links {
		if links[i].agent != nil {
			ai = i
			break
		}
	}
	if ai < 0 {
		return Verdict{}, false
	}
	ag := &links[ai]
	for i := 0; i < ai; i++ {
		if !c.serves(links, i, ai, "") {
			return Verdict{}, false
		}
	}
	for j := ai; j < len(links); j++ {
		l := &links[j]
		if l.agent != nil {
			if c.winForeign(l) != "" {
				return Verdict{}, false
			}
		} else if !c.aboveOK(l) {
			return Verdict{}, false
		}
	}
	if ag.agent.cli && !c.startedByPerson(links, ai) {
		return Verdict{}, false
	}
	me := &links[0]
	return Verdict{Tier: config.TierInfo, NoStop: true, Agent: ag.agent.name, Reasons: []string{
		agentNote(filepath.Base(me.image), ag.agent.name, filepath.Base(ag.image), ag.sig.Signer), me.sig.String()}}, true
}

// npmAgent: a coding agent installed with npm, its entry script run by a
// signed Node.js, from a shell you type into in a terminal.
func (c *Classifier) npmAgent(links []winLink) (Verdict, bool) {
	for i := range links {
		l := &links[i]
		if l.name != "node.exe" || !l.sig.Valid {
			continue
		}
		script := pythonScript(l.args[min(1, len(l.args)):]) // (node's options read alike, for this)
		if script == "" || !filepath.IsAbs(script) {
			continue
		}
		script = filepath.Clean(script)
		// npm's folder for everyone's packages: in your AppData, or next to a
		// Node.js installed for all users (or by nvm for Windows).
		const appData = `\appdata\roaming\npm\node_modules\`
		var roots []string
		if k := strings.Index(strings.ToLower(script), appData); k >= 0 {
			roots = append(roots, script[:k+len(appData)])
		}
		roots = append(roots, filepath.Dir(l.image)+`\node_modules\`)
		pkgDir, name := npmEntry(script, roots, `\`, true)
		if pkgDir == "" {
			continue
		}
		pkgDir += `\`
		npmBin := pkgDir[:strings.LastIndex(strings.ToLower(pkgDir), `\node_modules\`)]
		shell := c.typedShell(links, i, npmBin)
		if shell == "" {
			return Verdict{}, false
		}
		for j := 0; j < i; j++ {
			if !c.serves(links, j, -1, pkgDir) {
				return Verdict{}, false
			}
		}
		me := &links[0]
		return Verdict{Tier: config.TierWarn, NoStop: true, Agent: name, Reasons: []string{
			npmNote(filepath.Base(me.image), name, script, shell), me.sig.String()}}, true
	}
	return Verdict{}, false
}

// typedShell is the shell someone typed the command that started
// links[i] into (its name), "" if it wasn't started that way: an
// interactive shell started by a terminal, Explorer or a coding agent,
// through npm's own command shims (in npmBin) at most.
func (c *Classifier) typedShell(links []winLink, i int, npmBin string) string {
	for j := i + 1; j < len(links); j++ {
		l := &links[j]
		if !winShells[l.name] || !l.shell() {
			return ""
		}
		how, script := shellRun(l.name, l.args)
		switch how {
		case runScript:
			if strings.EqualFold(filepath.Dir(script), filepath.Clean(npmBin)) {
				continue // npm's codex.cmd
			}
			return ""
		case runInteractive:
			for k := j + 1; k < len(links); k++ {
				h := &links[k]
				if h.agent != nil || h.terminal() {
					return l.name
				}
				return ""
			}
		}
		return ""
	}
	return ""
}
