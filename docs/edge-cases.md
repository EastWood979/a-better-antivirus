# Edge cases: an audit across features and platforms

Status: audit (2026-11-29), against `main` at `dd40520`. Open branches
(`prerelease-fixes`, `netshield`, `owner-fixes-1`, `unix-hardening`) are
noted where they change the picture. No code was changed.

How "Today" was found: by reading the code (file references given). Where
the outcome depends on Windows or another product and wasn't tried, it says
**untested** and gives the expected behaviour. The Windows lab VM was in use
by another job during this audit, so nothing here was run in a VM. Every
"untested" item lists the VM check that would settle it.

Severity:
- **High**: protection is silently lost, the wrong person is protected, or
  a likely setup breaks ABA.
- **Medium**: a gap or repeated false alerts in a setup that real users
  have.
- **Low**: rare, cosmetic, or already mostly handled.

Test column: the test that covers it today, or **none**.

Multi-account behaviour has its own design in [multi-user.md](multi-user.md).
The account items below (A01–A12) are the edge-case view of it.

---

## Top 15 by severity

| # | ID | Edge case | Sev. | Fix in one line |
|---|---|---|---|---|
| 1 | A01 | Standard user installs with an admin's password: the **admin** gets protected, not the person using the PC | High | Protect the account signed in to the installer's session; later, every account |
| 2 | A02 | Running Setup again from another admin account switches the protected person; the old baits are orphaned and left behind by uninstall | High | Never change who is protected on a re-run; add instead |
| 3 | D01 | Smart App Control (on by default on many new Windows 11 PCs) blocks unsigned ABA since signing stopped | High | Detect it before installing and say so plainly; sign releases again |
| 4 | D03 | Defender or another AV quarantines `famsvc.exe` / `aba.exe`: ABA stops and nothing tells anyone | High | Check from a second place (app, Setup, scheduled check) and say "ABA isn't running"; keep cutting false positives |
| 5 | A03 | Every account except the protected one has no baits | High | Multi-account design |
| 6 | W07 | OneDrive starts backing up Desktop/Documents **after** install: baits stay in the old local folders, where stealers no longer look | High | Re-read each person's known folders at sign-in and every health check; move the baits |
| 7 | M02 | macOS: every update loses Full Disk Access (unsigned build = new identity); ABA is blind until the person flips the switch | High | Developer ID signing; until then the existing critical alert plus a one-click fix |
| 8 | P01 | Alert while the person is switched away (fast user switching) or signed out: never shown to them later | Medium | Watch sign-in, unlock and reconnect; show unseen open alerts |
| 9 | D04 | Controlled Folder Access stops unsigned ABA from making baits in Documents | Medium | Done (#116): the baits wait, Setup finishes, doctor and health say how to allow ABA |
| 10 | D06 | Company/school Group Policy turns file auditing off again every ~90 min: a repeated "auditing switched off" alert and up to 5 min blind each time | Medium | Spot policy-managed auditing, report it once, don't re-alert |
| 11 | N01 | Phone alert sent while offline, behind a captive portal or a proxy: tried 3 times in ~15 s, then lost | Medium | Queue unsent alerts on disk and retry when the network is back; use the system proxy |
| 12 | D02 | AV quarantines a **bait**: ABA puts it back every 5 min and alerts each time | Medium | See who removed it; if it's the AV, retire that bait once, with one note |
| 13 | L03 | Uninstall interrupted after the service is removed: baits stay forever, still carrying their audit rules | Medium | Keep the record until the last step; uninstall works without the service |
| 14 | S01 | Low disk: a catch can write up to 2 GB of memory images with no free-space check | Medium | Check free space first, cap the evidence folder |
| 15 | D07 | Security log set to "do not overwrite" fills up (or is cleared): ABA stops seeing reads | Medium | Check log size and retention at install and in health; alert on a log clear |

### What I'd fix first

1. **A01 + A02** together, as a small change on its own (multi-user.md
   stage 1). They're the most likely mistakes on a family PC, and A02 leaves
   real leftovers behind.
2. **D01 + D03**: protection that never starts or silently stops is the worst
   failure for a tripwire. Detecting SAC is a few lines. "ABA isn't running"
   needs one check outside the service.
3. **W07**: the Desktop is where stealers look first, and turning on OneDrive
   backup later is common (Windows nags people into it).
4. **P01 + N01**: alerts that never arrive.
5. Then the multi-account design (A03) in its stages, and the Mediums in the
   order above.

---

## A. Accounts and who is protected

### A01: standard user installs with an administrator's password
- **Status**: **Fixed in stage 1** (multiuser-stage1): the session's / login person is protected; VM-verified on Windows (real UAC prompt), Ubuntu and macOS.
- **Today**: `install.CurrentUser()` (Windows) uses the elevated process's
  token (`winsec.CurrentUserSID`), which is the **administrator** whose
  password was typed. The baits go into the admin's profile. The person
  using the PC gets nothing. On macOS, `su admin` then `sudo` gives
  `SUDO_UID` = admin, with the same result. Setup's "protecting <name>" line
  is the only sign.
- **Severity**: High (family PCs: the child's standard account is the one
  downloading cheats).
- **Fix**: protect the account signed in to the installer's session
  (`ProcessIdToSessionId` → `WTSQuerySessionInformation(WTSUserName)` /
  `WTSQueryUserToken`; folders via that token). Fall back to the token user.
  On macOS, prefer the console user when `SUDO_UID` isn't the console user.
  Finally the multi-account design.
- **Test**: none. VM check: standard account + admin password through
  ABA-Setup, then `aba doctor` "for <name>".

### A02: Setup or `aba configure` run again from another admin account
- **Status**: **Fixed in stage 1**: the protected person is kept, baits record their owner; VM-verified on all three.
- **Today**: "Saving your settings" sets `cfg.User = u` on every run
  (`internal/install/install.go:127`), including Setup's
  `--keep-settings` upgrade. Old baits stay on record with paths in the first
  person's profile. The Windows guard is now rooted in the new person's
  profile, so repairing and removing them fails, and health marks them
  `error`. Uninstall's `Remove(bs, cfg.User)` refuses them, so they stay on
  disk **after uninstall**, still carrying their audit rule. The recorder
  switches to the new person's real stores.
- **Severity**: High.
- **Fix**: keep the protected person on a re-run, and add the new one (multi-user
  design). Migration assigns stray baits to their profile's owner
  (multi-user.md Part 3 step 5).
- **Test**: none.

### A03: other accounts on the PC
- **Today**: only `cfg.User` has baits, recorder stores and the staged-file
  search. The traps (miner trap, clipboard per session, network record,
  NetShield) cover everyone.
- **Severity**: High for shared PCs.
- **Fix**: multi-user.md.
- **Test**: none.

### A04: accounts created after install / never signed in
- **Today**: never protected.
- **Severity**: Medium (part of A03).
- **Fix**: plant on first sign-in (session-change notification).
- **Test**: none.

### A05: the protected account is deleted
- **Today**: the profile goes, and the baits with it. Health tries to repair
  every 5 minutes. The guard has no root (`sysenv.ProfileDir` is empty), so
  each repair fails and the baits show `error`. Nobody is protected, and
  doctor doesn't say why.
- **Severity**: Medium.
- **Fix**: notice the profile is gone, mark the person `gone`, stop
  repairing, and say so in doctor and the app.
- **Test**: none.

### A06: account renamed
- **Today**: the profile folder name doesn't change on Windows. Only
  `cfg.User.Name` is stale in the app, doctor and alerts.
- **Severity**: Low.
- **Fix**: resolve the display name from the SID each time it's shown.
- **Test**: none.

### A07: Microsoft and Entra ID (work/school) accounts
- **Today**: they work like local accounts (the token SID, a profile in
  ProfileList). The name shows as `AzureAD\Name` or `MicrosoftAccount\…`.
- **Severity**: Low.
- **Fix**: friendlier name (`NetUserGetInfo` full name or the profile
  folder).
- **Test**: none.

### A08: roaming profiles (domain)
- **Today**: baits are planted in the local copy. At sign-out Windows copies
  them to the server and onto other PCs. The copy back resets timestamps, so
  `Check` sees "modified", sets `Created=false`, and the bait is **never
  deleted** at uninstall. The audit rule (SACL) may not survive the trip.
- **Severity**: Medium (domain only; rare for ABA's audience).
- **Fix**: skip profiles with `CentralProfile` set, and say so in doctor.
- **Test**: none.

### A09: mandatory or temporary profiles
- **Today**: a person signed in with a TEMP profile (Windows does this after
  profile corruption) or a `.man` profile has their files thrown away at
  sign-out. If that's the protected person: "A bait disappeared" alerts at
  every sign-in.
- **Severity**: Medium when it happens.
- **Fix**: skip these profiles (ProfileList `State` flags, `.bak` keys,
  `.man`). Don't alert when the whole profile folder was replaced.
- **Test**: none.

### A10: built-in Administrator / UAC off
- **Today**: handled. `session.pickToken` gives the plain token
  (`elevationDefault`), and the app opens full.
- **Severity**: Low.
- **Test**: `internal/session/apptoken_test.go` (`TestPickToken`).

### A11: Guest, `defaultuser0`, `WDAGUtilityAccount`, Windows Sandbox, kiosk (assigned access)
- **Today**: never protected (only the installer's account is).
- **Severity**: Low.
- **Fix**: an explicit skip list in the multi-account enumeration.
- **Test**: none (needed with the design).

### A12: popup shown to a different person
- **Today**: `NotifyDesktop` sends to every active session. Without the
  app, the popup gets the full alert, including the other person's bait
  path and the program.
- **Severity**: Low–Medium (privacy within a family).
- **Fix**: alert routing (multi-user.md 2.6). Standard users who aren't
  affected get nothing.
- **Test**: none.

---

## W. Windows folders, profiles and languages

### W01: Desktop/Documents synced by OneDrive (Known Folder Move) at install
- **Today**: baits go into `OneDrive\Desktop` etc. (`KnownFolderPath`), so
  they're **uploaded**: they show in OneDrive online and on the person's
  other PCs and phone. OneDrive reads them while syncing. The engine exempts
  it, and doctor already says "your Desktop is synced by OneDrive, so
  OneDrive will read baits there" (`internal/doctor/doctor.go:162`).
- **Severity**: Medium (confusing fake files appearing on other devices; a
  second PC with ABA sees them as "files of yours").
- **Fix**: say it at setup, in one line, with a switch to leave the
  synced-folder baits out. Owner question Q1 below.
- **Test**: partial. `doctor` tests the warning text; nothing about upload.

### W02: OneDrive Files On-Demand turns a bait into a placeholder
- **Today**: "Free up space" (or Storage Sense) dehydrates a bait. The
  guard opens placeholders the ordinary way (`guard_windows.go:350`). A read
  makes OneDrive's filter download it again, and the reader is still the
  opener, so detection should hold. **Untested**: whether the size and
  modification time that `Check` compares change after dehydration (that
  would trigger a "modified" bait that's no longer ever deleted), and
  whether the audit rule survives rehydration.
- **Severity**: Medium.
- **Fix**: set the "always keep on this device" attribute
  (`FILE_ATTRIBUTE_PINNED`) on baits in synced folders. VM check with a
  OneDrive account.
- **Test**: none.

### W03: localized Windows (German, French, Japanese…)
- **Today**: the local profile's folders keep English names on disk
  (`Desktop`, `Documents`), so bait paths are fine. But OneDrive's folders
  **are** localized (`OneDrive\Bureau`, `OneDrive\Dokumente`), and the
  classifier's drop zones match fixed English segments (`\desktop\`,
  `\downloads\`, `internal/classify/rules_windows.go`, `dropZones`). A
  script run from a French OneDrive Desktop isn't recognised as "dropped on
  the Desktop", so it's judged more mildly. Bait file names and contents are
  English everywhere: less convincing on a German PC.
- **Severity**: Medium (classifier), Low (names).
- **Fix**: build the drop zones from each person's real folders
  (`UserInfo.Desktop`/`Downloads`) as well as the English segments. Localized
  bait names later.
- **Test**: none.

### W04: profile folders on another drive (`D:\Users\…`) or Windows on D:
- **Today**: baits are fine: the guard's root comes from ProfileList
  (`sysenv.ProfileDir`). The autopsy's staged-file search hard-codes
  `C:\Windows\Temp`, `C:\Users\Public`, `C:\ProgramData`
  (`internal/autopsy/staged_windows.go:26`).
- **Severity**: Low.
- **Fix**: take those from `sysenv`.
- **Test**: none.

### W05: Documents moved by hand to another drive (`D:\Docs`)
- **Today**: handled. Known folders outside the profile are guard roots
  marked `owned`, used only while they belong to the person
  (`guard_windows.go`, `fsRoot.owned`).
- **Severity**: Low.
- **Test**: partial (`guard_windows_test.go`).

### W06: user names and paths with non-ASCII characters, spaces, long paths, 8.3 names
- **Today**: the guard checks every part with `paths.WinName` and refuses 8.3
  short names and `\\?\` paths. `paths.Long` expands short names. Expected
  fine. **Untested** for a Cyrillic/CJK user name end to end (install, catch,
  popup text, report page).
- **Severity**: Low.
- **Fix**: one VM run with such an account.
- **Test**: `paths` unit tests only.

### W07: OneDrive (or the person) moves Desktop/Documents **after** install
- **Today**: folders are captured once, at install (`cfg.User.Desktop`…). If
  OneDrive backup is switched on later (Windows prompts for it often), the
  real Desktop becomes `OneDrive\Desktop`. The baits stay in the old
  `C:\Users\x\Desktop`, which nothing shows any more and stealers don't
  enumerate (they ask Windows for the Desktop). The Desktop bait silently
  stops being on the Desktop. OneDrive also moves the existing files across,
  so "A bait disappeared" alerts fire and ABA puts them back in the old
  place.
- **Severity**: High (silent loss of the most important bait).
- **Fix**: re-read each person's known folders (from their token at sign-in;
  from `HKU\<sid>\…\User Shell Folders` when their hive is loaded) in the
  health check. When a folder moved, re-plant the baits in the new place and
  take the old ones away. When the bait was moved by OneDrive's move
  itself, adopt the moved copy (same file ID).
- **Test**: none.

### W08: Storage Sense / Disk Cleanup cleans Downloads or Recycle Bin
- **Today**: if Storage Sense is set to delete old files in Downloads, a
  Downloads bait would be deleted and put back with an alert. **Untested**
  which catalog baits sit in Downloads on Windows (the Windows catalog
  mostly uses Documents, Desktop, home, AppData).
- **Severity**: Low.
- **Fix**: treat deletion by Storage Sense (`svchost` with the StorSvc
  service, `cleanmgr.exe`) as a quiet re-plant, no alert.
- **Test**: none.

---

## D. Defences, policies and other security products

### D01: Smart App Control / S mode
- **Status**: **Done in stage 1**: Setup, install.ps1, doctor and the service-start error say so (registry state simulated in the VM).
- **Today**: releases are unsigned since #54. Smart App Control (on by
  default on many clean Windows 11 installs that passed its evaluation)
  blocks unsigned programs without good reputation: ABA-Setup.exe, aba.exe,
  famsvc.exe, aba-app.exe. Nothing in Setup, `install.ps1` or the service
  checks for it. **Untested** exactly what the person sees (expected:
  Setup won't start, or the service never starts). Windows in S mode only
  runs Store apps, so ABA can't be installed at all.
- **Severity**: High (SAC), Medium (S mode: rare, but the failure should be
  explained).
- **Fix**: `install.ps1` and Setup read
  `HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy\VerifiedAndReputablePolicyState`
  (1 = on) and S mode, and stop with a plain explanation. Long term: signing
  (docs/windows-signing.md). VM check with SAC on.
- **Test**: none.

### D02: another AV quarantines a bait
- **Today**: health finds it missing, puts it back, and raises "A bait
  disappeared" (warn, so it reaches the phone) every time. A product that
  keeps flagging it (a fake wallet or SSH key flagged as "exposed secret")
  makes this a loop every 5 minutes. The deleter isn't named.
- **Severity**: Medium.
- **Fix**: the delete event (4663 with DELETE, or the instant guard's
  OpDelete) names the program. If it's a known security product, retire the
  bait once with one note ("Defender removed the fake <x>; ABA won't put it
  back"), and never loop.
- **Test**: none.

### D03: an AV quarantines ABA itself
- **Status**: **Done in stage 1 (PC warning)**: package watchdog; phone alert later (owner).
- **Today**: VirusTotal flagged v0.10.0 (memory: av-false-positives). If
  `famsvc.exe` is quarantined, the service stops. A dead service sends no
  alert. The app and CLI only notice when someone opens them. **Untested**
  what the app shows when the service exe is missing.
- **Severity**: High.
- **Fix**: (1) the app and `aba status` say plainly "ABA isn't running" with
  the reason (service missing / stopped / binary gone). (2) A check that
  doesn't depend on the service: a new small scheduled task at sign-in
  (running Windows' own tools, so quarantining ABA doesn't remove it) shows a popup "ABA isn't protecting this PC: <reason>". (3) Keep
  cutting false positives (memory: av-false-positive-fixes). Owner question
  Q3 about a phone "ABA went quiet" message.
- **Test**: none.

### D04: Controlled Folder Access (Defender ransomware protection)
- **Today** (fixed for #116): CFA blocks programs it doesn't know (ABA's
  are unsigned) from making files in Documents, and answers "The system
  cannot find the file specified" (ERROR_FILE_NOT_FOUND), not "access
  denied". It blocks SYSTEM services too (famsvc). In the Win11 26100 VM
  the default protected folders did *not* include the Desktop: only the
  four Documents baits failed, as in #116. That used to fail Setup as a
  whole. Now a bait Windows refuses waits (`baits.Refused`, State.Waiting,
  as on macOS for #102): Setup finishes and says how to allow ABA; `aba
  doctor` warns with the fix; the service plants the baits at its next
  health check once `famsvc.exe` is allowed, and doesn't try while CFA
  still blocks it (`baits.FolderAccessBlocks` reads the CFA settings from
  the registry), so Windows Security shows no "blocked" toast every 5
  minutes. Uninstalling can't delete the baits in Documents either: it says
  so and points to File Explorer. The exclusion is never added silently:
  that's the AV's call (and the owner's no-overlap rule).
- **Severity**: Medium (the people who turn CFA on are ABA's audience).
- **Still open**: repairing a bait in Documents (the service) while CFA is
  on and ABA isn't allowed fails the same way; it shows as an unhealthy
  bait.
- **Test**: unit (refused_windows_test.go, install/waiting_windows_test.go:
  a deny rule and a missing Documents stand in for CFA); VM (#116 PR:
  v0.11.2 fails exactly like the report, the fix installs, waits, plants
  once allowed).

### D05: Tamper-protection-style tools and "optimizers" turning auditing off
- **Today**: handled. Health re-enables File System auditing every 5 minutes
  and alerts "File auditing was switched off" (`service_windows.go:570`).
  The instant (oplock) guard keeps working meanwhile.
- **Severity**: Low.
- **Test**: partial (alert kind exists; no automated test that flips it).

### D06: Group Policy owns the audit policy (company or school PCs)
- **Today**: if a policy sets "Audit File System" to *No auditing* or
  *Failure* (with "force subcategory settings"), Windows reapplies it at
  every policy refresh (90 min ± 30). ABA turns it back on within 5 minutes,
  and each time raises the warn alert, which goes to the phone. That's about
  16 alerts a day, with up to 5 minutes blind each time (instant guard still
  on).
- **Severity**: Medium.
- **Fix**: detect policy-managed auditing (`…\GroupPolicy\…\Audit\audit.csv`
  or the `Audit` policy key), show one health item ("your organisation's
  policy turns file auditing off; ABA turns it back on but is blind for
  minutes at a time"), and don't alert again for the same cause. Re-check
  right after a `gpupdate` event (Group Policy event 1502/1503) instead of
  waiting 5 minutes.
- **Test**: none.

### D07: Security event log full, cleared, or too small
- **Today**: ABA reads the Security log with a bookmark. A cleared log is
  handled (the subscription is rebuilt, `evtlog_windows.go:95`). Not handled:
  - retention "Do not overwrite events" plus a full log: no new events, so ABA
    is blind (instant guard still on);
  - a small log (20 MB default) wrapping during a service restart or
    update: reads in that window are lost;
  - a cleared log (event 1102) isn't treated as suspicious, though it's a
    classic attacker step;
  - `CrashOnAuditFail` (hardened PCs): a full log can stop the PC.
- **Severity**: Medium.
- **Fix**: at install, raise the Security log's maximum size if it's under
  (say) 128 MB, and remember the old value for uninstall. A health item for
  "do not overwrite" or a full log. Alert on 1102. Skip the flight recorder's
  audit rules when `CrashOnAuditFail` is set.
- **Test**: partial (stale subscription path).

### D08: another tripwire/EDR also using oplocks or suspending processes
- **Today**: unknown interaction. Two products holding oplocks on the same
  file shouldn't happen (ABA's baits are its own), but an EDR suspending the
  same process ABA froze, or resuming it, would undo the freeze. ABA's
  `procinfo.Hold` makes the freeze tamper-proof against the user, not
  against another SYSTEM product.
- **Severity**: Low.
- **Test**: none.

### D09: Windows Defender scans the baits
- **Today**: handled (MsMpEng from its real folder is allowed;
  `classify/rules_windows.go`).
- **Severity**: Low.
- **Test**: `classify_windows_test.go`.

---

## S. System state: power, time, disk, hardware

### S01: low disk space
- **Today**: an autopsy may copy up to 1 GB of memory per process and 2 GB
  per catch (`autopsy.go:117`), with no free-space check and no limit on the
  evidence folder in total. On a nearly full C: a catch can fill the disk.
  Then `state.json`'s atomic write fails, and a freeze may not be on record.
- **Severity**: Medium.
- **Fix**: skip the memory image (and say so in the report) when free space
  is under max(5 GB, 2× the image). Cap the evidence folder (e.g. 10 GB,
  oldest first). Health item for low disk.
- **Test**: none.

### S02: sleep, hibernate, fast startup, BitLocker
- **Today**: the service keeps running across sleep. Fast startup
  hibernates session 0, so the service isn't restarted at power-on. BitLocker
  doesn't matter (ABA runs after unlock). **Untested**: whether the oplock
  guards and the ETW network session survive a long hibernate.
- **Severity**: Low.
- **Fix**: run the health check on resume (`PBT_APMRESUMEAUTOMATIC`).
- **Test**: none.

### S03: clock changes and time zones
- **Today**: learning mode ends at a wall-clock time (`LearningUntil`), so
  moving the clock changes it. Alert times show local (tested). Freeze
  records use process creation times (PID reuse guard), which don't care
  about the clock.
- **Severity**: Low.
- **Test**: `ui/times_test.go`.

### S04: Windows on Arm vs x64
- **Today**: native arm64 and amd64 builds. The Arm VM is the main lab;
  Windows CI is x64. x64 stealers under emulation on Arm report their real
  x64 image path, so classification is the same. **Untested on Arm in CI**.
- **Severity**: Low.
- **Test**: lab only.

### S05: Windows 10 vs 11
- **Today**: Windows 10 may lack the machine-wide WebView2 runtime. The app
  then doesn't open and the popup is used (`service.appReady`). Toast styling
  differs. Windows 10 is out of support but still common.
- **Severity**: Low.
- **Test**: the app-ready fallback has unit tests. No Windows 10 VM run
  recorded.

---

## N. Network: phone alerts, updates, VPNs

### N01: no internet, captive portal, proxy
- **Today**: a phone alert is tried 3 times (backoff 2, 4, 8 s,
  `service.NotifyPhone`), then logged and dropped. There's no queue. The
  phone transport uses its own dialler and ignores proxies. The updater uses
  Go's default client, which reads proxy settings from the environment, and
  SYSTEM has none. So on proxy-only networks (offices, some schools) neither
  phone alerts nor updates work. Behind a captive portal, a request may get
  the portal's page instead of reaching ntfy.
- **Severity**: Medium.
- **Fix**: keep unsent phone alerts in the data folder and retry on network
  change and every few minutes for a day. Read the machine's WinHTTP proxy
  (`WinHttpGetDefaultProxyConfiguration`) and PAC/auto-detect for phone and
  updates. Check ntfy's JSON reply so a portal page doesn't count as sent.
  Doctor: "phone alerts can't get out: <why>".
- **Test**: none.

### N02: VPN with a kill switch, and isolation (Strict preset)
- **Today**: "Isolate" blocks everything except ABA. That also blocks the
  VPN client. With a kill-switch VPN, the default route may then be gone,
  and ABA's own alert can't leave either. NetShield (branch) handles VPN
  DNS.
- **Severity**: Medium (Strict only).
- **Fix**: when isolating, keep the VPN client's process allowed if the
  default route goes through its adapter. Or say in Strict's description that
  a VPN kill switch may stop phone alerts. VM check with WireGuard.
- **Test**: none.

### N03: miner using DNS-over-HTTPS or a hard-coded IP
- **Today**: the miner trap only sees pool names looked up through the PC's
  DNS. That's a known limit, not a bug.
- **Severity**: Low.
- **Test**: `minertrap` tests.

---

## P. The desktop app and popups

### P01: alert while the person is away (fast user switching, signed out)
- **Today**: only active sessions get it. No session-change handling. The
  alert waits in history until someone opens the app.
- **Severity**: Medium.
- **Fix**: multi-user.md 2.6 ("not there right now").
- **Test**: none.

### P02: two administrators active at once (Server, multi-session, console + RDP on Server)
- **Today**: both get the elevated app, and both can answer.
  **Untested**: what the second sees when the first already answered.
- **Severity**: Medium (rare on home PCs).
- **Fix**: every action re-checks that the alert is still open, and the app
  shows who answered.
- **Test**: none.

### P03: RDP sessions; no GPU; virtual machines
- **Today**: an RDP session is active and gets the app. WebView2 renders
  without a GPU (used in the VM labs).
- **Severity**: Low.
- **Test**: VM labs (manual).

### P04: several monitors, high or mixed DPI
- **Today**: the app is a Wails/WebView2 window. Per-monitor DPI is handled
  by WebView2. **Untested** at 150–200 % and when moved across monitors
  with different scaling. The task-dialog popup follows Windows.
- **Severity**: Low.
- **Fix**: one VM pass at 200 % and with two virtual monitors.
- **Test**: none.

### P05: WebView2 missing, broken, or updated while the app is open
- **Today**: handled. `appReady` checks the machine-wide runtime. If the
  app doesn't say "shown" within 30 s, the popup is used
  (`service/app_windows.go`).
- **Severity**: Low.
- **Test**: `service/appwatch_test.go`.

### P06: welcome tour is per machine
- **Today**: `paths.AppWelcomedFile()`. A second admin never sees the tour.
- **Severity**: Low.
- **Fix**: per person (`welcomed-<sid>`).
- **Test**: none.

---

## B. Baits and everyday behaviour

### B01: the person renames or moves a bait
- **Today**: health sees the old name missing, puts a new copy back, and
  alerts "A bait disappeared" (to the phone). The renamed copy keeps its
  audit rule. Reads of it produce events for a path ABA doesn't know, which
  are ignored. Uninstall leaves the renamed copy behind.
- **Severity**: Low–Medium.
- **Fix**: find the renamed copy by file ID (`paths.FileID`), take its audit
  rule off, and leave it as the person's file. If Explorer did it as the
  person, re-plant quietly: no phone alert, just a note.
- **Test**: none.

### B02: the person deletes a bait
- **Status**: **Done in stage 1, Windows only**: one bait deleted for good or to the Recycle Bin by its owner's Explorer is put back quietly; several baits, moves elsewhere and reads of the moved file are alerted, and the moved file stays watched by its file ID. Linux and macOS alert as before (a program can drive the file manager).
- **Today**: as B01: put back, alert.
- **Severity**: Low.
- **Fix**: deletion by Explorer as the bait's owner: quiet re-plant with a
  note on how to remove it for good (Settings > Baits).
- **Test**: none.

### B03: the person opens a bait themselves
- **Today**: by design. Notepad (signed Microsoft, not a LOLBin) reading it
  is an alert. Balanced doesn't freeze non-critical readers. "It's mine"
  trusts Notepad for that bait.
- **Severity**: Low.
- **Test**: engine tests.

### B04: preview pane, thumbnails, Search indexer
- **Today**: handled (`prevhost.exe`, `SearchProtocolHost.exe`,
  `SearchIndexer.exe` from their real folders).
- **Severity**: Low.
- **Test**: `classify_windows_test.go`.

### B05: backup, sync and cloud tools
- **Today**: signed sync clients (OneDrive, Dropbox, Google Drive) are known.
  Doctor lists sync/backup tools it sees (`doctor_windows.go:45`, Linux and
  macOS lists too). An unsigned or script-driven backup (rclone, restic,
  a PowerShell script copying Documents) is critical and gets **frozen** on
  Balanced.
- **Severity**: Medium.
- **Fix**: at setup, list the backup tools found and offer to trust them for
  the baits they'd touch. Name "your backup" in the alert when the program
  is a known backup tool.
- **Test**: partial (doctor).

### B06: developer tools reading credential baits
- **Today**: mostly handled.
  - **AWS**: the bait is retired when the AWS CLI v2 appears in Program
    Files (`Markers`), and SDK readers are treated as shared (`SharedSDK`).
    But an `aws` installed per-user, by pip, or by `winget --scope user`
    isn't a marker. Every `aws` command then reads the fake keys and uses
    them, so the canary token emails a "leak".
  - **git**: `.git-credentials` is a decoy only when the real file isn't
    there. If the person later sets `credential.helper store`, git writes
    into the bait (it becomes "modified", is kept, and is never deleted) and
    reads it on every push, which alerts.
  - **ssh**: never reads the odd backup name. Tools that scan `~/.ssh`
    (backup scripts, some SSH agents) trip it. That's what the catalog
    caveat says.
  - **IDE / ripgrep search across the home folder**: unsigned `rg.exe` from
    a user folder is critical, so the search gets frozen.
- **Severity**: Medium for developers.
- **Fix**: AWS: also treat `aws` on the person's PATH, or a non-ABA profile
  appearing in `~/.aws/config`, as "the real thing is here" and retire the
  bait. git: a signed `git.exe` writing the bait retires it. ripgrep/IDE: a
  trust prompt that names the tool.
- **Test**: `TestDecoyOwnerRetires`, `TestOnlyTheInstalledAppRetiresItsDecoy`
  cover markers. Nothing covers the per-user installs.

### B07: real browser or app installed later (Brave, Opera, Firefox, Exodus…)
- **Today**: handled. The decoy is retired when the genuine, signed app
  appears. Fakes are refused and alerted (`health.go`). More than one
  retirement a day is refused as suspicious. A real Chromium profile
  number reaching the fake one moves it (`profiles.go`).
- **Severity**: Low. With several accounts, an app installed for all users
  (Program Files) would retire the decoy for everyone, including accounts
  that never use it. Acceptable.
- **Test**: `blend_windows_test.go`, `embedded_windows_test.go`, engine
  bypass tests.

### B08: password managers
- **Today**: KeePass/KeePassXC don't open files in Documents by themselves
  (only their recent list). Browser-based managers never touch the files. A
  KeePass "open" dialog only lists names. Expected fine.
- **Severity**: Low.
- **Test**: none.

### B09: games with anti-cheat
- **Today**: kernel anti-cheat protects the game's own process. ABA never
  freezes a game unless it reads a bait. Cheat loaders are a top stealer
  route, and freezing them is the point. **Untested**: whether an anti-cheat
  driver objects to ABA's handles on the game's process (`OpenProcess` for
  the engine's process info).
- **Severity**: Low.
- **Test**: none.

### B10: a bait name the person already uses
- **Today**: handled. `baits.Settle` picks another name.
- **Severity**: Low.
- **Test**: `settle_test.go`.

---

## L. Install, update, uninstall

### L01: upgrading from each older version
- **Today**: config versions 1–5 are handled (AutoUpdate stays off for v1;
  the traps question is asked once for under v5; new baits are offered by
  `Since`). The `Honeypot` task/folder of the first versions is cleaned up
  (`migrateLegacy`). Old v0.10.x updaters bring only `aba.exe`, and the new
  service fetches the app 2 minutes later. There is **no automated
  upgrade-from-every-release test**: only the lab snapshot at 0.7.1.
- **Severity**: Medium (risk grows with each release).
- **Fix**: a Windows CI job that installs each published release from
  v0.5.0 on, then upgrades to the build, then runs doctor and the safe test.
  The same on Linux.
- **Test**: unit tests on config loading; lab only for real upgrades.

### L02: install interrupted (power cut, window closed)
- **Today**: steps run in order, not as one unit. The service may be left
  stopped. Config is saved before baits are planted. Re-running Setup
  repairs. The service starts at boot.
- **Severity**: Medium.
- **Fix**: on boot, if the config exists but the install didn't finish (a
  marker written at the start and removed at the end), the service runs a
  repair and says so in doctor.
- **Test**: none.

### L03: uninstall interrupted
- **Today**: the service is deleted first, then traps and freezes are
  released, then baits removed, then data cleaned. If it stops after "Removing
  baits" fails or before it runs, and the config is later gone, `Remove` has
  no person ("no config: they stay") and the baits are left for good, still
  carrying their audit rules.
- **Severity**: Medium.
- **Fix**: keep config and state until the very last step. Make `aba
  uninstall` complete from any half-done state (no service needed). Write
  `leftovers.json` for anything it couldn't remove.
- **Test**: none.

### L04: update interrupted
- **Today**: `update.Apply` keeps a rollback copy of the CLI and app.
  **Not checked in depth here**: a power cut between replacing `aba.exe` and
  `famsvc.exe`.
- **Severity**: Medium until checked.
- **Fix**: review `internal/update/apply.go` for a mixed-version start; the
  service should refuse to run with a CLI of another version and finish the
  update or roll back.
- **Test**: rollback tests (`update/apply_test.go`, `update/app_test.go`); no power-cut test.

### L05: two installs at once
- **Today**: Setup has a mutex (`SetupMutex`), but the CLI (`aba install`,
  `install.ps1`) has no machine-wide install lock. State writes are locked;
  config writes aren't. Two runs could stop and copy files and save config
  over each other.
- **Severity**: Low–Medium.
- **Fix**: one named mutex (`Global\ABA-Install`) taken by `install.Steps`,
  uninstall and update apply. The Setup mutex can be the same name.
- **Test**: none.

### L06: reinstall after uninstall without purge
- **Today**: alerts and evidence are kept. Config, state and the welcome
  marker are deleted, so the reinstall gets new bait names (new `Variant`).
  Baits that failed to be removed earlier (L03, A02) are now "files of
  yours": the new install plants around them, and they still carry the old
  audit rule.
- **Severity**: Low–Medium.
- **Fix**: read `leftovers.json` at reinstall and finish removing them.
- **Test**: none.

### L07: the `aba` CLI run from a copy outside Program Files
- **Today**: known. `aba doctor` from a non-installed copy reads audit rules
  as a bait read and gets frozen (memory: owner-batch).
- **Severity**: Low.
- **Fix**: planned separately.
- **Test**: none.

---

## M. macOS

### M01: several users on one Mac
- **Today**: only `cfg.User`. Popups go only to the person at the screen,
  even when the alert is about someone else.
- **Severity**: Medium.
- **Fix**: multi-user.md 2.12.
- **Test**: none.

### M02: Full Disk Access lost after an update, or revoked, or reset (`tccutil reset`, OS upgrade)
- **Today**: an unsigned build is a new identity to TCC after every update,
  so FDA is lost and eslogger can't run. The service notices and sends a
  critical alert (to the phone too) with the fix
  (`service_darwin.go:230`). Until the person flips the switch, ABA is
  blind.
- **Severity**: High (it's every update, on auto-update).
- **Fix**: Developer ID signing (owner action, memory: windows-signing /
  macos-signing). Meanwhile: `aba doctor --fix` already opens the page. Add
  the same button to the alert, and skip auto-update on macOS while
  unsigned, or ask first.
- **Test**: partial (alert text tests).

### M03: macOS versions
- **Today**: eslogger comes with macOS 13+. Install checks that
  `/usr/bin/eslogger` exists and stops with a plain message if it doesn't.
- **Severity**: Low.
- **Test**: install check only.

### M04: iCloud Desktop & Documents, "Optimize Mac Storage"
- **Today**: like OneDrive. Baits upload to iCloud and show on the person's
  other Apple devices. Storage optimization can evict them (dataless files).
  `bird`/`fileproviderd` are allowed readers (`classify/rules_darwin.go`).
  **Untested**: what `Check` sees for an evicted bait.
- **Severity**: Medium.
- **Fix**: as W01/W02. VM check with an Apple ID is hard, so check the
  dataless flag (`SF_DATALESS`) in `Check` and treat it as present.
- **Test**: none.

### M05: installed with `su admin` + `sudo` from a standard account
- **Today**: see A01.
- **Severity**: High (Mac families).
- **Test**: none.

---

## X. Linux

### X01: SELinux (Fedora, RHEL)
- **Today on main**: issue #60 (service starts in `init_t` and can't watch).
  **Fixed on `unix-hardening`** (relabel to `bin_t`, restart in place).
- **Severity**: High on main, fixed on the branch.
- **Test**: e2e on Fedora (branch).

### X02: AppArmor (Ubuntu, Debian, openSUSE)
- **Today**: no AppArmor profile confines ABA's service. Confined apps
  (snap Firefox) only see their own folders, which is fine. **Untested**: a
  distro with a default "unconfined user namespace" restriction
  (Ubuntu 24.04+) for any helper ABA starts.
- **Severity**: Low.
- **Test**: none.

### X03: immutable distros (Silverblue/Kinoite, SteamOS, NixOS, Ubuntu Core)
- **Today**: ABA installs to `/usr/local/lib/file-access-monitor` and
  `/etc/systemd/system`. On Silverblue `/usr/local` is writable
  (`/var/usrlocal`), so it's probably fine. On NixOS, `/etc/systemd/system`
  is generated from the system config and the install should fail. On SteamOS
  `/usr` is read-only, and `/usr/local` and `/etc` behaviour across updates is
  **untested**. Steam Deck owners are a real stealer target (game cheats).
- **Severity**: Medium (SteamOS), Low (others).
- **Fix**: detect read-only or managed targets before copying files and stop
  with a plain message. For SteamOS, consider `/var/lib` +
  `/etc/systemd/system` (kept across updates) and test in a SteamOS VM.
- **Test**: none.

### X04: no systemd (Alpine/OpenRC, Void/runit, Devuan, WSL without systemd)
- **Today**: `svcctl_linux.go` requires `/run/systemd/system` and
  `systemctl`, and install fails at the service step.
- **Severity**: Low.
- **Fix**: check at "Checking this computer" and stop with a plain "ABA needs
  systemd" before changing anything.
- **Test**: none.

### X05: kernels without fanotify permission events, containers
- **Today**: install checks fanotify (`fanwatch`).
- **Severity**: Low.
- **Test**: install check.

### X06: encrypted or mounted-at-login homes (systemd-homed, ecryptfs)
- **Today**: while the person is logged out, their home isn't mounted. Health
  sees every bait missing and "repairs" into the empty mount point
  underneath. Then alerts at next login when the real home is back with the
  real baits (or a mess of two sets).
- **Severity**: Medium where used.
- **Fix**: only check and plant while the home is mounted (compare the mount
  ID of the home with `/`; ask homed over D-Bus), and re-arm fanotify marks
  on mount.
- **Test**: none.

### X07: several users on Linux
- **Today**: popups go to everyone with a session bus; baits only for
  `cfg.User`.
- **Severity**: Medium.
- **Fix**: multi-user.md 2.12.
- **Test**: none.

### X08: localized XDG folders (`~/Bureau`, `~/Schreibtisch`)
- **Today**: handled. `xdgUserDirs` reads `user-dirs.dirs`.
- **Severity**: Low.
- **Test**: none found (e2e uses English folders).

---

## Questions for the owner (from this audit)

1. **When the Desktop and Documents are backed up to OneDrive or iCloud,
   should ABA still put fake files there, knowing they'll also show on the
   person's other devices and online?**
   *Recommendation: yes, keep them* (that's where stealers look). Say it
   plainly once at setup, with a switch to leave them out.
2. **Should the PCs where Smart App Control blocks ABA get a clear "ABA
   can't run here until it's signed" message instead of a failed install?**
   *Recommendation: yes*, and treat signing as the real fix when the budget
   allows.
3. **If ABA stops running (for example an antivirus removes it), should the
   phone get a message?**
   *Recommendation: yes, but later*: it needs a small outside "heartbeat"
   check (a scheduled check message that's cancelled while ABA is alive).
   First do the on-PC warning (D03), which needs no outside service.
4. **When someone deletes or renames a bait themselves, should that still
   send a phone alert?**
   *Recommendation: no*: if it was done in Explorer by the account's own
   person, put it back quietly and note it in the app. Deletion by anything
   else still alerts.

## P. The caught program's own files (Windows)

### P01: a program that holds, pads or links its own file

Before its alert, ABA looks at a caught program's file (its signature, its fingerprint, whether it's ABA's own
program, the DLLs it loaded from its own folder) without following a link, never waiting on an oplock the program
holds, and within a time limit (internal/safefile, service/filesafety_windows.go). What couldn't be checked is never
trusted, and two kinds of "couldn't" are kept apart (safefile.Unchecked):

- **What the program caused itself** (it holds its file, a link or stream, another computer, a file it deleted or
  made unreadable) counts as no signature: such a DLL next to a signed program is sideloading (critical), and such
  a program earns no pass anywhere. A file bigger than 512 MB isn't checked before the alert (that means reading
  all of it): a DLL that big next to a signed program is held against it; a program that big is "Unknown" but
  never earns a pass or counts as the genuine app.
- **What it didn't** (the check was slow, ABA had too many looks under way, ABA's own look failed) is "Unknown":
  never held against the genuine app at home reading its own decoy (warning, the decoy kept), a program in a folder
  only administrators can write to (warning) or the search indexer; a slow check of an administrator's program
  there isn't frozen on the spot either (the event log judges its read; ABA being busy is no such pass). A program
  in your own folders is still taken as unsigned (a stealer could otherwise make ABA slow or busy and walk past).
  A slow or busy check of a DLL next to a signed program is said in the alert, not held against it; DLLs with no
  signature of their own are checked first, and running out of time before one of them is held against it.
  A loaded DLL whose contents aren't on the PC is held against it too.

The folders inside Windows that standard users can write to (Tasks, Temp, tracing, spool\drivers\color and the
like) count as user folders: a fixed list of Windows' defaults (classify.userWritableWinDirs), not a look at each
folder's permissions; it only changes anything when a signature couldn't be checked. One look runs per file at a time (a file that never answers takes one of the 32 look
slots, not all of them); ABA's own firewall name is learnt when the service starts, and isolation cuts the PC off
even if it couldn't be. What's found about a file is kept (a day) only by its change journal number (USN): its owner
can put its times back, not that. A drive without a change journal (FAT, exFAT: most USB sticks) keeps nothing:
each look reads the file again. A OneDrive file that's on the PC (in sync) is read like any; `attrib +O` is just a
mark. A trust rule pinned to a fingerprint never matches a program on another computer, or one bigger than 512 MB.
Known limits of these checks: where the genuine app of a decoy installs in your own folders (Discord, a browser
installed per user), a merely slow signature check holds that program frozen for up to 30 s while it's checked (the
genuine app pauses, then runs on); at most 4 such long checks (or long DLL checks) run at once, and past that the
program is judged without the longer check (critical, as unchecked). For a signed program's DLLs, ones carrying a
signature of their own (a plausible certificate table) that are still unchecked after 30 s are only mentioned; a
stealer could fake such a table well enough to be checked last. Something frozen during such a long check and a
service stop is let go when ABA starts again (no verdict was reached). Its fingerprint and full download mark are
added a moment after the alert; the popup and the phone alert carry
"Downloaded from" when the mark alone can be read within 0.2 s.

### P02: a copy of ABA's program running something else (process herpaderping, ghosting)

"Is this ABA's own program?" compares the file on disk (its identity, then its size and SHA-256), not the image the
process is running. A process created from a file that was then overwritten with a copy of aba.exe would be taken for
ABA's own tool if it runs as administrator. This only matters for an attacker who already has administrator rights;
a check of the running image against the file (reading its in-memory headers) is a possible follow-up.
