package cli

import (
	"fmt"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
	"github.com/vulnix0x4/a-better-antivirus/internal/tour"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
)

type installFlags struct {
	yes         bool
	preset      string
	learning    int
	canaryEmail string
	ntfyTopic   string
	baits       []string
	autoUpdate  bool
	keep        bool
	clippers    bool
	miners      bool
	setClippers bool // the flag was given
	setMiners   bool
	undo        bool
	setUndo     bool
	setUpdate   bool   // --auto-update was given
	netshield   string // --netshield: lists to block, "off", or "" (not given)
	user        string // --user: whom to protect (an administrator's choice; see install.Person)
}

func theme() *huh.Theme { return ui.Theme() }

func installCmd() *cobra.Command { return newInstallCmd(checkAndInstall) }

// checkAndInstall refuses an extra this system doesn't have, then installs.
func checkAndInstall(f installFlags) error {
	if f.setClippers && f.clippers && !install.ClipboardBaitSupported() {
		return exitf("the clipboard bait is %s", platform.ErrUnsupported)
	}
	if f.setMiners && f.miners && !minertrap.Supported() {
		return exitf("the miner trap is %s", platform.ErrUnsupported)
	}
	if f.setUndo && f.undo {
		if err := undo.Sys().Supported(); err != nil {
			return err
		}
	}
	if f.netshield != "" {
		cats, err := netshield.ParseCategories(f.netshield)
		if err != nil {
			return err
		}
		if len(cats) > 0 && !netshield.Supported() {
			return exitf("NetShield: %s", netshield.Unsupported())
		}
	}
	return runInstall(false, f)
}

// newInstallCmd is `aba install`, handing its parsed flags to run.
func newInstallCmd(run func(installFlags) error) *cobra.Command {
	var f installFlags
	c := &cobra.Command{
		Use:   "install",
		Short: "Set it up, or repair it",
		Long:  "Installs A Better Antivirus with a guided setup. Run it again any time to repair or change settings.",
		Example: "  aba install\n" +
			"  aba install --yes --preset balanced\n" +
			"  aba install --yes --preset strict --learning 3 --ntfy-topic my-secret-topic\n" +
			"  aba install --yes --auto-update=false\n" +
			"  aba install --yes --clippers --miners\n" +
			"  aba install --yes --netshield=malware,ads\n" +
			"  aba install --yes --keep-settings\n" +
			"  aba install --yes --keep-settings --user alex",
		RunE: func(cmd *cobra.Command, args []string) error {
			f.setClippers, f.setMiners = cmd.Flags().Changed("clippers"), cmd.Flags().Changed("miners")
			f.setUpdate = cmd.Flags().Changed("auto-update")
			f.setUndo = cmd.Flags().Changed("undo")
			return run(f)
		},
	}
	c.Flags().BoolVarP(&f.yes, "yes", "y", false, "non-interactive: use defaults and flags")
	c.Flags().StringVar(&f.user, "user", "", "the account to protect (default: the person at this computer; once set up, ABA keeps protecting the same account unless this names another)")
	c.Flags().StringVar(&f.preset, "preset", "balanced", "alert | balanced | strict")
	c.Flags().IntVar(&f.learning, "learning", 3, "learning mode days, 0 = respond fully right away (only changes something with strict)")
	c.Flags().StringVar(&f.canaryEmail, "canary-email", "", "create canary tokens that email this address")
	c.Flags().StringVar(&f.ntfyTopic, "ntfy-topic", "", "send phone alerts to this ntfy.sh topic")
	c.Flags().StringSliceVar(&f.baits, "baits", nil, "bait IDs to plant (default: recommended); see `aba bait catalog`")
	c.Flags().BoolVar(&f.autoUpdate, "auto-update", true, "install new signed releases automatically (--auto-update=false to turn off)")
	c.Flags().BoolVar(&f.clippers, "clippers", false, "detect clippers with the clipboard bait (--clippers=false to turn it off; not given: as it is, off on a first install)")
	c.Flags().BoolVar(&f.miners, "miners", false, "detect hidden crypto miners with the miner trap (--miners=false to turn it off; not given: as it is, off on a first install)")
	c.Flags().BoolVar(&f.undo, "undo", false, "ransomware undo: keep copies of your files to restore after a catch; uses disk space (--undo=false to turn it off; not given: as it is, off on a first install)")
	c.Flags().StringVar(&f.netshield, "netshield", "", "block sites with NetShield: lists, comma-separated (malware,ads,telemetry,adult,gambling,social,piracy,bypass), \"default\" (malware,ads), \"all\" or \"off\" (not given: as it is, off on a first install)")
	c.Flags().BoolVar(&f.keep, "keep-settings", false, "with --yes, when ABA is already installed: repair or upgrade it and keep every setting (the other flags then only count on a first install)")
	return c
}

func configureCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "configure",
		Short: "Change baits, response, phone alerts, updates",
		RunE:  func(cmd *cobra.Command, args []string) error { return runInstall(true, installFlags{}) },
	}
}

func runInstall(reconfigure bool, f installFlags) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	// Whom it protects (the person at this computer, or whom ABA protects
	// already: see install.Person), so the questions fit their folders.
	ch, err := install.Person(f.user)
	if err != nil {
		return err
	}
	u := ch.User
	existing, _ := config.LoadConfig()
	plan := baits.Plan(u, install.OurBaits(u.SID))

	fmt.Println()
	fmt.Println(ui.Banner("setup"))
	fmt.Println()

	var o install.Options
	if f.yes && f.keep && existing != nil {
		// What "Keep my settings" does in the guided setup, without the questions.
		sec, _ := config.LoadSecrets()
		o = ui.KeepOptions(ui.WizardInput{User: u, Plan: plan, Existing: existing, Secrets: sec})
	} else if f.yes {
		o = install.Options{Preset: f.preset, LearningDays: f.learning, CanaryEmail: f.canaryEmail, CleanRecent: true, PhoneMinTier: config.TierWarn, AutoUpdate: f.autoUpdate}
		// Only what was asked for: a silent install never switches a trap on
		// by itself, and an existing one keeps what it has.
		if f.setClippers {
			o.ClipboardBait = &f.clippers
		}
		if f.setMiners {
			o.MinerTrap = &f.miners
		}
		if f.setUndo {
			o.Undo = &f.undo
		}
		if f.netshield != "" {
			cats, _ := netshield.ParseCategories(f.netshield)
			o.NetShield = &cats
		}
		if f.ntfyTopic != "" {
			o.Phone = config.PhoneConfig{Kind: "ntfy", Ntfy: config.NtfyConfig{Server: "https://ntfy.sh", Topic: f.ntfyTopic}}
		} else if sec, err := config.LoadSecrets(); err == nil {
			o.Phone = sec.Phone
		}
		want := map[string]bool{}
		for _, id := range f.baits {
			want[strings.TrimSpace(id)] = true
		}
		for _, a := range plan {
			if a.Available && ((len(want) == 0 && a.Spec.Default) || want[a.Spec.ID]) {
				o.Baits = append(o.Baits, a.Spec.ID)
			}
		}
		if existing != nil {
			for _, b := range existing.Baits {
				if b.Path != "" {
					o.CustomBaits = append(o.CustomBaits, b.Path)
				}
			}
		} else {
			// A first install: what no flag decided, the app's welcome tour
			// asks the first time it opens (ABA-Setup.exe asks nothing).
			left := tourLeft(f, support{install.ClipboardBaitSupported(), minertrap.Supported(), netshield.Supported()})
			o.Tour = &left
		}
	} else {
		if !ui.IsTTY() {
			return exitf("no terminal for the interactive setup; use `aba install --yes`")
		}
		sec, _ := config.LoadSecrets()
		var ok bool
		o, ok, err = ui.RunWizard(ui.WizardInput{User: u, Plan: plan, Existing: existing, Secrets: sec, Change: reconfigure})
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println(ui.Dim.Render("Cancelled. Nothing was changed."))
			return nil
		}
		if existing == nil {
			o.Tour = &[]string{} // everything was just asked
		}
	}

	o.Version = Version
	o.User = f.user
	fmt.Println()
	title := "Setting up A Better Antivirus"
	if existing != nil {
		title = "Updating your setup"
	}
	if err := ui.RunSteps(title, install.Steps(o)); err != nil {
		return err
	}
	fmt.Println()
	fmt.Println(doneCard(existing == nil))
	if f.yes || !ui.IsTTY() {
		return nil
	}
	fmt.Println()
	run := true
	if err := huh.NewConfirm().Title("Want to see it catch something?").
		Description("A harmless copy of ABA in your Temp folder reads a bait, the way a stealer would.\n" +
			words.testNothingLeaves).
		Affirmative("Run the safe test").Negative("Not now").Value(&run).WithTheme(theme()).Run(); err != nil || !run {
		fmt.Println(ui.Hint("Any time:", "aba test"))
		return nil
	}
	fmt.Println()
	return runTest()
}

// support is which optional extras this system has.
type support struct{ clipboard, miners, netshield bool }

// tourLeft is what a first `aba install --yes` leaves for the app's welcome
// tour: each extra this system has that no flag decided (package tour).
// Ransomware undo is never in it: it's turned on in Settings › Undo (or
// --undo, /UNDO=1), never offered.
func tourLeft(f installFlags, has support) []string {
	var left []string
	if f.ntfyTopic == "" {
		left = append(left, tour.Phone)
	}
	if has.clipboard && !f.setClippers {
		left = append(left, tour.Clipboard)
	}
	if has.miners && !f.setMiners {
		left = append(left, tour.Miners)
	}
	if has.netshield && f.netshield == "" {
		left = append(left, tour.NetShield)
	}
	if !f.setUpdate {
		left = append(left, tour.Updates)
	}
	return left
}

// doneCard is the "you're protected" summary at the end of setup, built from
// what was actually saved.
func doneCard(first bool) string {
	cfg, err := config.LoadConfig()
	if err != nil {
		return ui.Good.Render(ui.IconOK) + " A Better Antivirus is installed."
	}
	st, _ := config.LoadState()
	sec, _ := config.LoadSecrets()
	return renderDoneCard(cfg, st, sec, first)
}

// waitingLine says how many baits wait for Full Disk Access (baits.Wait).
func waitingLine(st *config.State) string {
	if names := baits.WaitingNames(st); len(names) > 0 {
		return ui.Fainter.Render(fmt.Sprintf("  ·  %d more waiting (aba doctor)", len(names)))
	}
	return ""
}

func renderDoneCard(cfg *config.Config, st *config.State, sec *config.Secrets, first bool) string {
	w := min(ui.Width()-2, 84)
	inner := w - 6

	active := 0
	if st != nil {
		for _, b := range st.Baits {
			if b.Status != "retired" {
				active++
			}
		}
	}
	head := "You're protected."
	if !first {
		head = "All set. You're protected."
	}
	rows := [][2]string{
		{"Baits", fmt.Sprintf(words.watchedBy, active) + waitingLine(st)},
		{"Response", cfg.PresetName() + ui.Fainter.Render("  ·  "+responseLine(cfg))},
	}
	if cfg.Learning(timeNow()) && cfg.LearningMatters() {
		rows = append(rows, [2]string{"Learning", ui.Until(cfg.LearningUntil) + ui.Fainter.Render("  ·  critical threats are stopped meanwhile")})
	}
	if sec != nil && sec.Phone.Enabled() {
		rows = append(rows, [2]string{"Phone", sec.Phone.Describe()})
	} else {
		rows = append(rows, [2]string{"Phone", ui.Fainter.Render("off  ·  ") + ui.Code.Render("aba configure")})
	}
	switch {
	case cfg.ClipboardBait && cfg.MinerTrap:
		rows = append(rows, [2]string{"Also catches", "clippers and hidden crypto miners"})
	case cfg.ClipboardBait:
		rows = append(rows, [2]string{"Also catches", "clippers"})
	case cfg.MinerTrap:
		rows = append(rows, [2]string{"Also catches", "hidden crypto miners"})
	}
	if cfg.Undo.On {
		rows = append(rows, [2]string{"Ransomware undo", "on" + ui.Fainter.Render("  ·  "+undoSettingsLine(cfg.Undo))})
	}
	if cfg.NetShield.On {
		var names []string
		for _, id := range cfg.NetShield.Categories {
			if c, ok := netshield.CategoryByID(id); ok {
				names = append(names, strings.ToLower(c.Label))
			}
		}
		rows = append(rows, [2]string{"NetShield", "blocks " + strings.Join(names, ", ")})
	}
	if cfg.AutoUpdate {
		rows = append(rows, [2]string{"Updates", "automatic" + ui.Fainter.Render("  ·  signed releases only")})
	} else {
		rows = append(rows, [2]string{"Updates", "manual" + ui.Fainter.Render("  ·  ") + ui.Code.Render("aba update")})
	}

	body := []string{
		ui.Good.Bold(true).Render(ui.IconOK+" ") + ui.Bold.Render(head),
		"",
		ui.KV(rows),
		"",
		ui.Cmd([][2]string{
			{"aba test", "watch it catch a harmless fake stealer"},
			{"aba", "live dashboard: health and alerts"},
			{"aba doctor", "check that everything is armed"},
		}),
		"",
		ui.Callout("Don't open the bait files yourself: that counts as a read. To look at one safely: "+ui.Code.Render("aba bait show <id>"), inner),
	}
	card := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(ui.Leaf).Padding(1, 2).Width(w)
	return card.Render(strings.Join(body, "\n")) + "\n" + ui.Fainter.Render("  New terminal windows have the aba command on their PATH.")
}

// responseLine says in a few words what happens to a critical reader.
func responseLine(cfg *config.Config) string {
	acts := cfg.Responses[config.TierCritical]
	switch {
	case len(acts) == 0:
		return "alerts only, never acts"
	case config.Has(acts, config.ActionIsolate):
		return "critical: frozen, " + platform.PC + " cut off the network"
	case config.Has(acts, config.ActionKill):
		return "critical: killed"
	case config.Has(acts, config.ActionFreeze) && config.Has(acts, config.ActionBlockProgram):
		return "critical: frozen and cut off the internet"
	case config.Has(acts, config.ActionFreeze):
		return "critical: frozen"
	}
	return "critical: blocked"
}

func uninstallCmd() *cobra.Command {
	var purge, yes, fromApp bool
	c := &cobra.Command{
		Use:   "uninstall",
		Short: words.uninstallShort,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			fmt.Println()
			fmt.Println(ui.Banner("uninstall"))
			fmt.Println()
			if !yes && ui.IsTTY() {
				ok := false
				desc := words.uninstallDesc
				if !purge {
					desc += "\nYour alert history is kept (add --purge to delete it too)."
				}
				huh.NewConfirm().Title("Uninstall A Better Antivirus?").Description(desc).Affirmative("Uninstall").Negative("Cancel").Value(&ok).WithTheme(theme()).Run()
				if !ok {
					fmt.Println(ui.Dim.Render("Cancelled. Nothing was changed."))
					return nil
				}
				fmt.Println()
			}
			if fromApp {
				// The app waits for this to show the canary tokens' links: it
				// isn't closed under it (only when it really is the app).
				install.SpareCallingApp()
			}
			links := install.CanaryLinks() // (gone with the secrets file afterwards)
			if err := ui.RunSteps("Removing A Better Antivirus", install.UninstallSteps(purge)); err != nil {
				return err
			}
			fmt.Println("\n" + ui.Good.Render(ui.IconOK) + " " + ui.Bold.Render("A Better Antivirus is uninstalled.") + ui.Dim.Render(words.uninstallDone))
			if len(links) > 0 {
				if jsonMode {
					// Each link manages its token: the app shows them in a window
					// of its own, never on its page (appapi keepLinks).
					setDetails(map[string]any{"canaryLinks": links})
				} else {
					fmt.Println("\n" + ui.Warn.Render("!") + " Your canary tokens still alert until you turn them off. Open each link (and keep them to yourself):")
					for _, l := range links {
						fmt.Println("  " + l)
					}
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&purge, "purge", false, "also delete alert history and logs")
	c.Flags().BoolVarP(&yes, "yes", "y", false, "don't ask for confirmation")
	c.Flags().BoolVar(&fromApp, "from-app", false, "asked for in the ABA app (which stays open to show what's left to do)")
	c.Flags().MarkHidden("from-app")
	return c
}
