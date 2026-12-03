# Fake password window: the Mac stealer asking for your password

A Mac stealer can't open your keychain, your browsers' saved passwords or
anything root owns without your login password, and no bait can stand in for
it. So it asks you. Atomic (AMOS), Poseidon, Odyssey, Banshee, Cthulhu,
MacSync and their relatives all do the same thing in the first seconds:

1. show a window that looks like the system's own, through `osascript`
   (AppleScript): `display dialog "…enter your password…" default answer ""
   with hidden answer`, titled "System Settings", "System Preferences" or
   "Application Helper", often with the lock icon, **in a loop**;
2. check what was typed with `dscl . authonly <you> <password>` (or
   `dscl . -authonly`), and loop until it's right;
3. use it: `security unlock-keychain -p <password>` on your login keychain,
   `security find-generic-password -ga Chrome` for each browser's key,
   `echo <password> | sudo -S …` for root.

Once the password is typed, it's gone, and ABA's baits come too late for it.
This trap catches the window itself, as it opens. ABA's service already sees
every program start on a Mac (Apple's Endpoint Security, through `eslogger`),
with its arguments, so the window is seen in the same moment osascript
starts: before it has drawn anything.

The code: `internal/classify/prompt_darwin.go` (what a command is, and who's
behind it), `internal/service/password_darwin.go` (the trap),
`internal/engine/password.go` (the alert), `internal/procinfo/redact.go`
(passwords out of every command line ABA keeps).

## What it recognises

| command | counts as |
|---|---|
| `osascript` with `display dialog … with hidden answer`, from `-e`, a script file, a compiled `.scpt` (its `sysodlog`/`htxt` codes) or JXA (`hiddenAnswer`) | **a window** asking for a password |
| `dscl <node> -authonly <user> <password>`, `dscl . authonly …`, `dscl -P <password>` | **a check** of a password |
| `sudo -S` (any spelling: `-S`, `-kS`, `--stdin`) | **a check** |
| `security unlock-keychain -p`, `security dump-keychain`, `security find-generic-password` / `find-internet-password` with `-g` or `-w` for a browser's key (Chrome, Brave, Edge, Opera, Vivaldi, Arc, "… Safe Storage"…) | **the keychain** |

Not counted, on purpose:

- **The system's real password windows.** System Settings, installers,
  Keychain Access, and `do shell script … with administrator privileges` all
  ask through SecurityAgent, which the program asking never sees the password
  of. That's the window macOS wants you to type into.
- **A plain dialog** with no hidden answer, and **`security` reading anything
  else** (Wi-Fi passwords, a developer's own item, certificates).
- **An AppleScript you run in Script Editor**: the window is Script Editor's
  own, no osascript starts.

## Who's behind it

A window, a check or a keychain use is judged by the chain of programs that
led to it, the way ABA judges a bait's reader. The chain is followed up from
the command until it reaches a shell you typed into (a terminal), a coding
agent ABA knows, or an installed app that's signed. What's above that point
is yours, and isn't held against it.

| behind it | ABA does |
|---|---|
| a program with no valid signature that isn't root's; a script in Downloads, `/tmp`, `/var/folders` or on a disk image; commands piped into a shell (`curl … \| bash`); a signed app that hands a shell its code on the command line from one of those places | **critical: frozen and cut off.** The window's `osascript` is frozen with the chain behind it, up to (not including) your terminal or the app you trust. Any unsigned program of that chain in your folders loses its internet too |
| a shell you typed into, with the code handed on the command line (`/bin/bash -c "$(curl …)"`, the ClickFix way), **showing a password window or checking a password** | **critical**: nothing you paste to install a program draws its own password window (sudo asks in the terminal) or checks your password with `dscl` |
| a command you typed in Terminal, a script of yours in your home folder, a coding agent, a signed app running from a disk image or Downloads | **a warning** for a window ("Fine if you started it yourself. If it appeared after you opened a download or pasted something into Terminal, it's fake: don't type your password in it"), never frozen. A check or keychain use from there is only written in the log |
| an installed signed app, Apple's own, a script only an administrator can have put there, or anything started as root (Jamf, Kandji, Mosyle and other device-management tools ask that way) | nothing; a line in the log |

One more rule ties a window to what comes after it: when the same chain
that showed a window (warned about, not frozen) then checks a password or
opens the keychain within 15 minutes, that's a catch. A ClickFix run some
other way than `bash -c` (code `eval`ed in your own shell) that pops the
window, gets the password and checks it is frozen at the check, and its
internet is cut before it sends anything.

What the person sees, on a catch:

> **ABA: Fake password window frozen: don't type your password in it**
>
> This window asking for your password is fake: don't type your password in
> it. macOS asks for your password in its own windows, never through
> osascript; a stealer made this one look like them
>
> Program: osascript (pid 1017) … Started by: launchd → Meeting Helper (pid
> 1015) → osascript
>
> What ABA did: ✓ Froze it; with it: Meeting Helper (pid 1015) ✓ Cut its
> internet ✓ Also cut the internet of Meeting Helper
>
> A window still asking for your password is fake: don't type in it.
> Killing its program closes it.
>
> Kill it? Yes = Kill it (recommended) · No = It's mine: unfreeze it (this
> time only) · Cancel = Decide later (it stays frozen)
>
> Yes or No then brings up macOS's own password window, naming A Better
> Antivirus: that one is real.

That last line matters here more than anywhere: ABA's popup asks the
service to kill or unfreeze through macOS's own administrator prompt (the
password is how ABA knows a person, not the stealer, answered). Right after
"don't type your password", the person is told which window that is.

There's no "It's mine, trust it": what's frozen is Apple's own `osascript`,
`dscl` or `security`, run by something else. Unfreezing is for this time.
The check and keychain alerts read "Password stealer caught checking your
Mac's password" and "Stealer caught going for your keychain". The alert's
reasons name what's behind it: "/tmp/update.sh is behind it: a script in
/tmp, where downloads and scratch files land".

## The password never lands anywhere

The commands this trap looks at carry the password in their arguments
(`dscl . authonly you hunter2`). ABA keeps command lines in its alerts, its
log, its flight record and the evidence folder. So every command line ABA
reads on a Mac goes through `procinfo.RedactSecrets` first: the password
after `dscl … -authonly`/`authonly <user>`, `-P` and `-passwd <user>`,
`security … -p`/`-P`/`-o`, `-w` on an `add-…` command, `sysadminctl`'s
`-password`, `-newPassword`, `-oldPassword` and `-adminPassword`, and
`echo … | sudo -S`, as its own arguments or inside an `sh -c` string, is
replaced with `‹hidden›`. In the lab, ABA's data folder (alerts, log,
evidence) held none of the passwords used. The trap's own log lines say what a command did ("checked
whether a password is admin's with dscl -authonly"), never its arguments.

## Lab results

Tart VM, a fresh clone of `aba-mac-base` (macOS 26.6.2, Apple silicon), ABA
installed with `aba install --yes --preset balanced` (Full Disk Access
granted ahead, as the end-to-end test does). Evidence:
`~/aba-vm-lab/mac-password-prompt/runs/`.

### AMOS-like stand-in, main vs this branch

`standin` (Go, unsigned, in `Meeting Helper.app` on a disk image, opened with
`open` the way a person double-clicks it) does what AMOS does, in order, and
logs each step: the `osascript` dialog through `sh -c` in a loop, then `dscl
. authonly`, `security unlock-keychain -p`, `security find-generic-password
-ga "Chrome"`, then posts the password to a listener on the host.

| | main (4188f34) | this branch |
|---|---|---|
| the window | shown; the password typed into it | **frozen 37 ms after osascript started** (6 ms on the final build), before it drew: it never appeared |
| `dscl . authonly` | "password is right" | never ran |
| keychain | unlocked, Chrome key asked for | never touched |
| the listener | `POST /log user=admin&password=admin` | **nothing** |
| ABA | no alert (only Finder and Quick Look reading baits, noted quietly) | critical "Fake password window frozen", 44 ms to the alert; osascript and Meeting Helper frozen; both cut off |
| after 100 s | | the dialog's `giving up after 90` never fired (osascript really frozen); the stand-in's log still at "dialog 1: showing" |
| Kill | | macOS's own admin window, then both processes gone; alert resolved |

A `.command` file in Downloads (opened in Terminal, as a double-click does)
that copies a script to `/tmp/update.sh` and runs it, which shows the dialog
(lock icon, "System Preferences"), then `dscl . -authonly`, unlock and
`curl`: **caught 165 ms after osascript started**, frozen with both bash
scripts (not the Terminal's zsh); reasons "/tmp/update.sh is behind it: a
script in /tmp"; `aba kill` ended them. Nothing reached the listener.

### A real Atomic (AMOS) build

MalwareBazaar sample `6cbcd5c5b3c1bdef…` (AmosStealer, "MioLab", first seen
2026-12-02, a universal Mach-O signed ad hoc as `ILoveNeko`), run on the same
VM with its network cut first: a pf ruleset in the VM that drops everything
but the host's ssh (checked: no internet, no host, no ping). Admin's
password-less `sudo` was removed and the password changed to one nobody
knows. Copied to `~/Downloads/Installer` and opened with `open`, as a
download is.

| | this branch |
|---|---|
| what it did | `sh -c "osascript -e 'display dialog \"Please enter your password to continue\" default answer \"\" with icon 2 buttons {\"Continue\"} … with hidden answer'"` |
| ABA | **caught 4 ms after osascript started**, alert 10 ms later: "Fake password window frozen"; osascript, its `sh` and `Installer` frozen; osascript and Installer cut off. Reasons: "/Users/admin/Downloads/Installer, a program with no valid signature (ad-hoc signature (no developer)), is behind it" |
| the window | never appeared |
| after 2.5 minutes | the same three processes, 0.00 s of processor time, nothing new started, no bait opened, no `dscl`; the autopsy: "No sign it read anything real" |
| `aba kill` | evidence saved, all three ended, alert resolved |

The same build's other stages weren't run: a Foxveil/ClickFix zsh first stage
(`0185c19eb944…`) needs a key from the one-liner that starts it (its
`_sync_tag`), which MalwareBazaar doesn't have. Read statically, it decrypts
its next stage with `xxd`, `openssl` and `gunzip` and pipes it into `zsh`,
which is the "piped into a shell" chain above.

### No false alarms

On the same VM, with this branch installed:

| what | result |
|---|---|
| MDM-style policy: a LaunchDaemon runs a root-owned script from `/Library/Application Support/JAMF/tmp/`, which shows a hidden-answer dialog to the person with `launchctl asuser … sudo -u` and checks it with `dscl /Search -authonly` | **left alone**, both the window and the check: "started by the system for an administrator" |
| a developer's AppleScript with a hidden-answer dialog, run in Script Editor | nothing (no osascript starts); dialog answered normally |
| the same dialog typed in Terminal (`osascript -e 'display dialog … with hidden answer'`) | a **warning** only ("A command opened a window asking for your password"); not frozen, answered normally |
| `security find-generic-password -s Chrome -g` and `security dump-keychain` typed in Terminal | only a log line, no alert |
| a `.command` in Downloads asking for admin rights the real way (`do shell script … with administrator privileges`) | nothing; SecurityAgent's window, typed into, ran as root |
| Keychain Access opened, its own password prompt answered | nothing |
| System Settings → Users & Groups → Add User…, unlocked with the password | nothing |
| Homebrew installed (`NONINTERACTIVE=1 /bin/bash -c "$(curl … install.sh)"`, which also installed the Command Line Tools), then `brew install jq` | nothing: not even a log line (no hidden-answer dialog, no `dscl`, no keychain use, no `sudo -S` anywhere in it) |

Unit tests (`prompt_darwin_test.go`, `redact_test.go`, `password_test.go`)
cover each command form above and each chain: AMOS from an unsigned app, `sh
-c`, the check alone, a `/tmp` script, `curl | bash`, piped osascript,
Odyssey's signed app running a script from `/var/folders`, the ClickFix
check; and, never caught, Jamf, an MDM script in `/tmp` owned by root, a
root daemon using `sudo -u`, a signed app, Script Editor, a script inside a
signed app. The engine's tests (Windows-only harness, run in CI) check that
the window is frozen with its chain and cut off, a typed one is only said,
and a coding agent's check is never frozen.

### Found and fixed on the way

- Every alert's "What ABA did" counted what was frozen besides the program
  as "process(es) it started", even when the engine had frozen what started
  it ("Froze it and 1 process(es) it started" for the app behind the
  window). It now names them: "Froze it; with it: Meeting Helper (pid
  1015)". This shows in every alert that freezes a starter, not only this
  trap's.
- The kill popup's text was cut off by osascript's dialog at the bottom;
  shortened until all of it shows.
- `dscl -passwd`, `security set-keychain-password -o` and `sysadminctl`'s
  password options are kept out of command lines too (the lab's own
  password change would otherwise have been one).

## What it can't see

- **AppleScript fed on standard input** (`osascript <<EOF`, `curl … |
  osascript`) or built at run time (`run script (do shell script …)`):
  osascript's arguments hold no dialog. The window isn't caught; what comes
  after it is (the `dscl` check from that chain, piped into a shell, is a
  catch), so the stealer is frozen and cut off before it sends, but the
  password was typed.
- **A stealer that never checks or uses the password through these tools**
  (asks once, keeps whatever was typed, and uses Apple's frameworks
  directly). The window is still caught when it comes from osascript.
- **A window drawn by the stealer itself** (its own Cocoa or Swift window
  instead of osascript). Nothing starts; that window is the stealer's own
  program, which the bait rules catch when it goes for the data.
- **Code `eval`ed in your own terminal**, rather than through `bash -c`,
  looks typed: a warning for the window, and the check after it is a catch
  (it's the same chain).
- **The frozen window stays on the screen** when osascript had already drawn
  it. Nothing typed into it goes anywhere (the program is frozen); killing
  it closes the window. In the lab it was frozen before it drew.
- **A CI runner or script of your own** that unlocks your login keychain
  with `security unlock-keychain -p` from an unsigned program in Downloads or
  `/tmp` is caught. Run it from your home folder, or sign it.

## Not overlapping Apple

XProtect has signatures for known AMOS builds and removes them when it scans,
and macOS 26.4 warns before a paste into Terminal runs. Neither looks at what
a password window is: XProtect doesn't block a new build's dialog, the paste
warning is one click (and Script Editor or a `.command` file skip it). This
trap is about the behaviour that every one of these stealers needs, whatever
the build: it doesn't scan files or match signatures.
