# Questions people ask

Short answers. The [README](../README.md) has the details, and [How ABA compares](comparison.md) covers where ABA
fits next to your antivirus.

### Do I still need Windows Defender (or my antivirus)?

Yes. Keep it on. Your antivirus tries to stop malware before it runs. ABA is a tripwire for the stealer that got
past it anyway: it sits on fake passwords, wallets and app data and freezes whatever goes for them. The two don't
get in each other's way.

### What is famsvc.exe ("File Access Monitor")?

ABA's background service. `famsvc.exe` is an exact copy of `aba.exe` that Windows runs as the service **File Access
Monitor**, from `C:\Program Files\File Access Monitor`. The plain name is on purpose: a stealer that lists services
doesn't see "antivirus" there. Installed apps and the Start menu still show it as A Better Antivirus.

To check yours: right-click it, **Properties → Details** shows *A Better Antivirus* and the version, and `aba doctor`
names the program the service runs. You can also compare its SHA-256 with the release's signed `SHA256SUMS.txt`
([how](../README.md#what-is-famsvcexe-file-access-monitor)).

### Does it slow my PC down?

No. ABA has no kernel driver and doesn't scan your files. It plants a few dozen bait files and lets the system watch
just those. A program that never touches a bait never meets ABA. In a 10-minute idle test on a Windows 11 virtual
machine the service used about 0.4% of one processor core and 70 MB of memory. The app's 3D view uses some
processor and graphics while its window is open; close it and ABA keeps working.

### What if it stops one of my own programs?

Click **It's mine** on the alert (or run `aba trust <id>`). That undoes everything ABA did to it and stops alerting
about that program reading that bait. Signed, installed software that reads a bait (Edge or a search tool, say) is
only noted quietly in `aba alerts`, with no popup. Backup tools that copy your whole profile can be allowed up front
with `aba ignore add "<path>" --signer <publisher>`.

If a well-known program trips ABA, please [tell us](https://github.com/vulnix0x4/a-better-antivirus/issues/new?template=false_positive.yml):
those usually become a built-in rule.

### Will ABA stop my coding agent (Claude Code, Codex, Cursor, VS Code…)?

No. The coding agents ABA knows are recognized by their publisher's code signature, and their reads (and those of
the shells and tools they start) are only noted quietly, at every protection level. Codex, Claude Code and Gemini
CLI installed with `npm install -g` get a warning instead, when you start them from a terminal, and are never
frozen either. Something unsigned between the agent and the read (a project's script, say) is still judged on its
own: see [Coding agents](coding-agents.md).

### My antivirus or VirusTotal flags ABA. Is it safe?

A few engines sometimes flag new ABA releases. ABA does things that look odd out of context: it watches files,
freezes programs and can cut a program off the network. Releases are built in the open by GitHub Actions, and
every file is listed in a `SHA256SUMS.txt` signed with ABA's release key. Check that the hash of your download
matches, and report the detection to the antivirus company as a false positive. We report released files too
([how](false-positive-reports.md)).

### Does NetShield work with my VPN?

Yes. NetShield asks your VPN's own DNS server, so your VPN's names keep working and nothing leaks outside the
tunnel. This was tested with WireGuard and OpenVPN on Windows, Linux and macOS. It steps aside, and says so, in two
cases: a VPN that takes over all of DNS itself (Tailscale's "Override local DNS", some company VPNs), and on Windows
a VPN kill switch that only lets DNS reach the VPN's server. It's back as soon as the VPN disconnects. If you use a
VPN app, leave the "DNS bypass" list off: it blocks VPN providers' sites. More in [netshield.md](netshield.md#vpns).

### What about a PC with several accounts?

Today ABA protects one account: the person signed in at the PC when ABA was set up, even if someone else typed the
administrator password. Other accounts on the same PC don't get baits yet. Protecting every account is the next
stage ([multi-user.md](multi-user.md)). To choose the account yourself: `aba install --user <name>`, or
`ABA-Setup.exe /USER=<name>`.

### What does ABA send over the internet?

Only what you set up, and the update check:

- phone alerts, if you turn them on (to ntfy, Discord, Pushover or your email server);
- canary tokens, if you turn them on (your email goes to canarytokens.org so it can warn you);
- NetShield's block lists, if NetShield is on (downloaded from HaGeZi's lists on GitHub);
- with automatic updates on, a check with GitHub about once a day;
- if the install is missing the miner trap's list of mining pools or the desktop app (an older version updated
  itself, or ABA was set up from the bare program), ABA fetches its own version's copy from its GitHub release and
  checks it against the release signature, then stops asking.

No telemetry, no accounts, no usage statistics. Alerts and reports stay on your PC.

### Can I get new versions early?

Yes: turn on **Get new versions early (beta)** in the app (Settings → Updates), or run `aba update channel beta`.
You get each new version a few days before everyone else, signed and checked exactly like a release, and you move to
the release when it's out. To go back, switch it off (`aba update channel stable`). ABA never installs an older
version, so a PC on a beta stays on it until the release catches up. More in [beta.md](beta.md).

### How do I uninstall it?

Windows: **Settings → Apps → Installed apps → A Better Antivirus → Uninstall**, or **Remove ABA** in the app's
Settings → Upkeep, or `aba uninstall` in an administrator terminal. macOS and Linux: `sudo aba uninstall`. Everything
ABA changed is put back (the list is in the [README](../README.md#what-gets-changed-on-your-pc)). Your alert history
and saved evidence are kept unless you add `--purge`.

### Should I open a bait file to see what's in it?

No. Opening one counts as a read, and ABA will react. Use `aba bait show <id>` (or **See what's inside** in the app):
it shows the content without touching the file.

### I found a way around ABA.

Please report it privately, not in a public issue: see [SECURITY.md](../SECURITY.md).
