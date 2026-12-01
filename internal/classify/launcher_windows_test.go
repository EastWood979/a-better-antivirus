package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A signed Java or Python started by an unsigned program in your folders
// (issue #101: HappnMovie.exe, a fake movie app in AppData\Local\Programs,
// running a bundled javaw.exe on a jar in AppData) is a stealer; the same
// runtime started by you, your tools or a signed launcher is not.
func TestRuntimeJudgedByItsLauncher(t *testing.T) {
	const (
		javaw     = `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
		javawPF   = `C:\Program Files\Eclipse Adoptium\jre-21.0.5.11-hotspot\bin\javaw.exe`
		javaPF    = `C:\Program Files\Eclipse Adoptium\jdk-21.0.5.11-hotspot\bin\java.exe`
		happn     = `C:\Users\Admin\AppData\Local\Programs\lmyo1jy\HappnMovie.exe`
		cmdExe    = `C:\Windows\System32\cmd.exe`
		conhost   = `C:\Windows\System32\conhost.exe`
		psExe     = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		pwshExe   = `C:\Program Files\PowerShell\7\pwsh.exe`
		explorer  = `C:\Windows\explorer.exe`
		terminal  = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.3231.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe`
		vscode    = `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
		python    = `C:\Users\bob\AppData\Local\Programs\Python\Python312\python.exe`
		pyLaunch  = `C:\Windows\py.exe`
		blackExe  = `C:\Users\bob\AppData\Local\Programs\Python\Python312\Scripts\black.exe`
		venvPy    = `C:\Users\bob\code\site\.venv\Scripts\python.exe`
		venvTool  = `C:\Users\bob\code\site\.venv\Scripts\pytest.exe`
		uvTool    = `C:\Users\bob\.local\bin\ruff-lsp.exe`
		oldTool   = `C:\Users\bob\AppData\Roaming\Python\Scripts\tool.exe`
		node      = `C:\Program Files\nodejs\node.exe`
		scoopPy   = `C:\Users\bob\scoop\shims\python.exe`
		scoopReal = `C:\Users\bob\scoop\apps\python\current\python.exe`
		gitBash   = `C:\Users\bob\AppData\Local\Programs\Git\usr\bin\bash.exe`
		mintty    = `C:\Users\bob\AppData\Local\Programs\Git\usr\bin\mintty.exe`
		mcLaunch  = `C:\Users\bob\AppData\Local\Programs\Minecraft Launcher\MinecraftLauncher.exe`
		mcJava    = `C:\Users\bob\AppData\Roaming\.minecraft\runtime\java-runtime-delta\windows-x64\java-runtime-delta\bin\javaw.exe`
		idea      = `C:\Users\bob\AppData\Local\Programs\IntelliJ IDEA Community Edition\bin\idea64.exe`
		svchost   = `C:\Windows\System32\svchost.exe`
		services  = `C:\Windows\System32\services.exe`
		pfApp     = `C:\Program Files\OldVendor\launcher.exe`
		pd        = `C:\ProgramData\updater\upd.exe`
		dl        = `C:\Users\bob\Downloads\CoolGame\Game.exe`
		fakeCmd   = `C:\Users\bob\AppData\Roaming\sys\cmd.exe`
		fakeJava  = `C:\Users\bob\AppData\Roaming\sys\java.exe`
		trusted   = `C:\Users\bob\AppData\Local\Programs\HomeTool\HomeTool.exe`
	)
	oracle := provenance.Result{Signed: true, Valid: true, Signer: "Oracle America, Inc."}
	psf := provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	sigs := map[string]provenance.Result{
		javaw: oracle, javawPF: oracle, javaPF: oracle, mcJava: oracle,
		cmdExe: ms, conhost: ms, psExe: ms, pwshExe: ms, explorer: ms, terminal: ms, vscode: ms, svchost: ms, services: ms,
		python: psf, pyLaunch: psf, venvPy: psf, scoopReal: psf,
		node:     {Signed: true, Valid: true, Signer: "OpenJS Foundation"},
		mcLaunch: {Signed: true, Valid: true, Signer: "Mojang AB"},
		idea:     {Signed: true, Valid: true, Signer: "JetBrains s.r.o."},
		happn:    unsigned, pfApp: unsigned, pd: unsigned, dl: tampered, fakeCmd: unsigned, fakeJava: unsigned, trusted: unsigned,
		blackExe: unsigned, venvTool: unsigned, uvTool: unsigned, oldTool: unsigned, scoopPy: unsigned, gitBash: unsigned, mintty: unsigned,
	}
	type proc struct {
		image, cmd string
	}
	cases := []struct {
		name  string
		chain []proc // the reader first, then what started it, parent first
		bait  string
		rules []config.IgnoreRule
		sigs  map[string]provenance.Result // overrides
		tier  config.Tier
		why   string // in the first reason
	}{
		// What issue #101 saw, and the same through a console.
		{"stealer chain (#101)", []proc{{javaw, `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe -jar C:\Users\Admin\AppData\Local\java\app.jar`}, {happn, ""}},
			"chrome", nil, nil, config.TierCritical,
			`javaw.exe was started by HappnMovie.exe, an unsigned program in your AppData folder (C:\Users\Admin\AppData\Local\Programs\lmyo1jy): typical of stealers disguised as games, movie apps and tools`},
		{"through cmd.exe and conhost", []proc{{javaw, ""}, {cmdExe, ""}, {conhost, ""}, {happn, ""}}, "discord", nil, nil, config.TierCritical,
			"javaw.exe was started by HappnMovie.exe (through cmd.exe, conhost.exe), an unsigned program"},
		{"through PowerShell 7", []proc{{javawPF, ""}, {pwshExe, ""}, {happn, ""}}, "discord", nil, nil, config.TierCritical, "(through pwsh.exe)"},
		{"through java.exe", []proc{{javawPF, ""}, {javaPF, ""}, {happn, ""}}, "", nil, nil, config.TierCritical, "(through java.exe)"},
		{"from Downloads, bad signature", []proc{{node, ""}, {dl, ""}}, "", nil, nil, config.TierCritical, "a program whose signature doesn't check out in your Downloads folder"},
		{"from ProgramData", []proc{{python, ""}, {pd, ""}}, "", nil, nil, config.TierCritical, "in the ProgramData folder"},
		{"signature not checked in time", []proc{{javaw, ""}, {happn, ""}}, "", nil,
			map[string]provenance.Result{happn: {Unknown: true, Unchecked: provenance.UncheckedSlow, Error: "slow"}}, config.TierCritical, "couldn't check in time"},
		{"a copy of cmd.exe in AppData is a launcher", []proc{{javaw, ""}, {fakeCmd, ""}, {explorer, ""}}, "", nil, nil, config.TierCritical, "started by cmd.exe, an unsigned"},
		{"an unsigned java.exe is a launcher", []proc{{javaw, ""}, {fakeJava, ""}, {explorer, ""}}, "", nil, nil, config.TierCritical, "started by java.exe, an unsigned"},

		// The launcher can't be judged: as before.
		{"launcher exited", []proc{{javaw, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"too many go-betweens", []proc{{javaw, ""}, {cmdExe, ""}, {cmdExe, ""}, {cmdExe, ""}, {cmdExe, ""}, {cmdExe, ""}, {happn, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"launcher's file unknown", []proc{{javaw, ""}, {"", ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},

		// Normal use stays a warning.
		{"python from Explorer", []proc{{python, `"` + python + `" C:\Users\bob\code\sync.py`}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"python from cmd in Windows Terminal", []proc{{python, ""}, {cmdExe, ""}, {terminal, ""}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"python from PowerShell in VS Code", []proc{{python, ""}, {psExe, ""}, {vscode, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"python through py.exe", []proc{{python, ""}, {pyLaunch, ""}, {cmdExe, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"pip's launcher (black.exe)", []proc{{python, `"` + python + `" "` + blackExe + `" .`}, {blackExe, ""}, {cmdExe, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"a venv's tool, through the venv's python.exe", []proc{{python, `"` + python + `" -X utf8 "` + venvTool + `" -q`}, {venvPy, `"` + venvPy + `" "` + venvTool + `" -q`}, {venvTool, ""}, {psExe, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"uv's tool launcher", []proc{{python, `"` + python + `" ` + uvTool}, {uvTool, ""}, {pwshExe, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"setuptools' launcher and its -script.py", []proc{{python, `"` + python + `" "C:\Users\bob\AppData\Roaming\Python\Scripts\tool-script.py"`}, {oldTool, ""}, {cmdExe, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"node from a terminal", []proc{{node, `"` + node + `" C:\Users\bob\AppData\Roaming\npm\node_modules\x\cli.js`}, {cmdExe, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"Scoop's shim", []proc{{scoopReal, ""}, {scoopPy, ""}, {terminal, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"Git Bash", []proc{{python, ""}, {gitBash, ""}, {mintty, ""}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"signed Minecraft launcher", []proc{{mcJava, ""}, {mcLaunch, ""}, {explorer, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"Gradle daemon under IntelliJ", []proc{{javawPF, ""}, {javaPF, ""}, {idea, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"started by a service", []proc{{javawPF, ""}, {services, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"started by Task Scheduler", []proc{{javaw, ""}, {svchost, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"unsigned launcher in Program Files", []proc{{javawPF, ""}, {pfApp, ""}}, "", nil, nil, config.TierWarn, "scripting runtime"},
		{"a launcher you trusted", []proc{{javaw, ""}, {trusted, ""}}, "discord", []config.IgnoreRule{{Path: trusted}}, nil, config.TierWarn, "scripting runtime"},
		{"a launcher you trusted for another bait", []proc{{javaw, ""}, {trusted, ""}}, "discord", []config.IgnoreRule{{Path: trusted, Baits: []string{"chrome"}}}, nil, config.TierCritical, "started by HomeTool.exe"},
	}
	for _, tc := range cases {
		anc := map[uint32][]procinfo.Ancestor{}
		cmds := map[uint32]string{}
		var all []procinfo.Ancestor
		for i, p := range tc.chain {
			pid := uint32(1000 + 10*i)
			cmds[pid] = p.cmd
			if i > 0 {
				all = append(all, procinfo.Ancestor{PID: pid, Image: p.image, CreateTime: int64(100 - i)})
			}
		}
		for i := range tc.chain {
			anc[uint32(1000+10*i)] = all[min(i, len(all)):]
		}
		c := &Classifier{Env: env, Ignore: tc.rules,
			CommandLine: func(pid uint32) string { return cmds[pid] },
			Ancestors:   func(pid uint32) []procinfo.Ancestor { return anc[pid] },
			Verify: func(img string) provenance.Result {
				if s, ok := tc.sigs[img]; ok {
					return s
				}
				return sigs[img]
			},
		}
		reader := tc.chain[0].image
		v := c.Final(reader, 1000, Bait{ID: tc.bait}, sigs[reader])
		if v.Tier != tc.tier || len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.why) {
			t.Errorf("%s: got %s %q; want %s with %q", tc.name, v.Tier, v.Reasons, tc.tier, tc.why)
		}
		// The same goes for a relative of a reader being frozen with it
		// (no bait: see the engine's partOfIt).
		if pv := c.Final(reader, 1000, Bait{}, sigs[reader]); (pv.Tier == config.TierCritical) != (tc.tier == config.TierCritical) && tc.rules == nil {
			t.Errorf("%s, as a relative: %s %q", tc.name, pv.Tier, pv.Reasons)
		}
	}
}

// A runtime running a script from where downloads land is critical by that
// alone, whoever started it; and without the probes nothing changes.
func TestLauncherRuleNeedsItsProbes(t *testing.T) {
	javaw := `C:\Users\Admin\AppData\Local\java\java\bin\javaw.exe`
	oracle := provenance.Result{Signed: true, Valid: true, Signer: "Oracle America, Inc."}
	c := &Classifier{Env: env}
	if v := c.Final(javaw, 5, Bait{ID: "chrome"}, oracle); v.Tier != config.TierWarn {
		t.Fatalf("no probes: %+v", v)
	}
	c.Ancestors = func(uint32) []procinfo.Ancestor {
		return []procinfo.Ancestor{{PID: 4, Image: `C:\Users\Admin\AppData\Local\Programs\x\x.exe`}}
	}
	if v := c.Final(javaw, 5, Bait{ID: "chrome"}, oracle); v.Tier != config.TierWarn {
		t.Fatalf("no signature check: %+v", v)
	}
	c.Verify = func(string) provenance.Result { return unsigned }
	if v := c.Prelim(javaw, 5, Bait{ID: "chrome"}); v.Tier != config.TierCritical || !strings.Contains(v.Reasons[0], "unsigned scripting runtime") {
		t.Fatalf("before its own signature is known a runtime is held as unsigned: %+v", v)
	}
	c.CommandLine = func(uint32) string { return `"` + javaw + `" -jar C:\Users\Admin\Desktop\game.jar` }
	if v := c.Final(javaw, 5, Bait{ID: "chrome"}, oracle); v.Tier != config.TierCritical || !strings.Contains(v.Reasons[0], "from your Desktop") {
		t.Fatalf("a dropped script says it first: %+v", v)
	}
}

func TestPythonScript(t *testing.T) {
	for cmd, want := range map[string]string{
		`python.exe C:\a\b.py x`:               `C:\a\b.py`,
		`python.exe -u -X utf8 -W ignore b.py`: `b.py`,
		`python.exe -c "print(1)" b.py`:        ``,
		`python.exe -m pip install x`:          ``,
		`python.exe -mpip`:                     ``,
		`python.exe -E -s "C:\S\black.exe" .`:  `C:\S\black.exe`,
		`python.exe -- x.py`:                   `x.py`,
		`python.exe -`:                         ``,
		`python.exe`:                           ``,
	} {
		if got := pythonScript(SplitCommandLine(cmd)[1:]); got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}
