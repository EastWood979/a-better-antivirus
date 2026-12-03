# Coding agents

An AI coding agent (Claude Code, Codex, Cursor, VS Code's agent, Windsurf, Antigravity…) reads and searches your
files all day, and so do the shells and tools it starts: `grep -r` through your home folder, `cat` a file, list a
folder. To a tripwire that looks like a stealer going through your baits. Without help, a developer would get
alerts all day, and on Strict their agent would be frozen in the middle of its work.

So ABA trusts the coding agents it knows, narrowly. This page says which ones, how they're recognized, what is
trusted, and what still isn't.

## What you'll see

| Who read the bait | What ABA does |
|---|---|
| A known agent, checked by its publisher's signature, or a shell or tool it started (see below) | Noted quietly in `aba alerts` (no popup), never frozen or cut off at any protection level, and it may go through several apps' data without being taken for a stealer |
| A known agent installed with npm (`npm install -g @openai/codex`, `@anthropic-ai/claude-code`, `@google/gemini-cli`), started from a terminal you typed into | A warning, so you hear about it, but never frozen or cut off at any level, and it may go through several apps' data |
| Anything else, including all of the cases under [What isn't trusted](#what-isnt-trusted) | Judged exactly as before |

## Which agents, and how they're recognized

Never by a program's name or folder: anything can call itself `claude` or sit in a folder called `Cursor`. ABA
checks who signed the program and which of their programs it is.

**macOS**: the Developer ID team that signed it and the program's signing identifier (which the signature covers, so
renaming a file doesn't change it). Each was checked on the publisher's own download with `codesign` and Gatekeeper
(`spctl`: "Notarized Developer ID").

| Agent | Team | Signing identifier |
|---|---|---|
| Claude Code (native install, or npm's native package) | Anthropic PBC (Q6L2SF6YDW) | `com.anthropic.claude-code` |
| Claude (the app) | Anthropic PBC (Q6L2SF6YDW) | `com.anthropic.claudefordesktop` and its helpers |
| Codex (the app, in ChatGPT.app; the `codex` program in it or in npm's `@openai/codex-darwin-*`) | OpenAI OpCo, LLC (2DC432GLL2) | `com.openai.codex` and its helpers; `codex` |
| Antigravity, Antigravity IDE, and the language server their agent runs in | Google LLC (EQHXZ8M8AV) | `com.google.antigravity`, `com.google.antigravity-ide` and their helpers; `language_server*` |
| Cursor (now called Grok Build) | VDXQ22DGB9 (the certificate says "Hilary Stout") | `com.todesktop.230313mzl4w4u92` and its helpers |
| VS Code, VS Code Insiders | Microsoft Corporation (UBF8T346G9) | `com.microsoft.VSCode`, `com.microsoft.VSCodeInsiders` and their helpers |
| Windsurf (now called Devin), its language server and its `devin` program | EXAFUNCTION, INC. (83Z2LHX6XW) | `com.exafunction.windsurf` and its helpers; `language_server_macos_*`; `devin` |
| T3 Code | T3 Tools, Inc. (ARK85ZXQ4Z) | `com.t3tools.t3code` and its helpers |
| Zed | Zed Industries, Inc. (MQ55VZLNZQ) | `dev.zed.Zed`, `dev.zed.Zed-Preview` |

**Windows**: the name in the program's Authenticode certificate (exactly, and signed into the program itself, not
through a Windows catalog), the program's file name, and the product name in its version information, which the
signature covers too. The product name matters: Microsoft also signs PowerShell, and a copy of `pwsh.exe` renamed
`Code.exe` has Microsoft's certificate and VS Code's file name, but not VS Code's product name.

| Agent | Certificate | Program, product name |
|---|---|---|
| Claude Code | Anthropic, PBC | `claude.exe`, "Claude Code" |
| Claude (the app) | Anthropic, PBC | `claude.exe`, "Claude" (not checked on a download) |
| Codex | OpenAI OpCo, LLC | `codex.exe` (it has no version information) |
| VS Code, VS Code Insiders | Microsoft Corporation | `Code.exe`, "Visual Studio Code"; `Code - Insiders.exe` |
| Cursor | Anysphere, Inc. | `Cursor.exe`, "Cursor" (only the installer's signature was checked) |
| Windsurf / Devin | Exafunction, Inc. | `Windsurf.exe` or `Devin.exe` (only the installer's signature was checked) |
| Antigravity, Antigravity IDE | Google LLC | `Antigravity.exe`, `Antigravity IDE.exe` (see below) |
| T3 Code | T3 Tools Inc | `T3 Code (Beta).exe`, "T3 Code (Beta)" |
| Zed | Zed Industries Inc | `Zed.exe`, "Zed" (only the installer's signature was checked) |

Antigravity's own `Antigravity.exe` (version 2.37) comes **unsigned** in its installer, and so does its language
server: until Google signs them, they aren't recognized and are judged as before.

**Linux** has no code signatures, so "vouched for" means what it means everywhere else in ABA on Linux: a package
installed the program, in folders only root can write to. An agent is known by the package that owns its program
and the program's name, as the publishers' own Debian packages install them: `code` and `code-insiders` (VS Code),
`cursor`, `windsurf` and `devin-desktop` (Windsurf, with its language server and `devin` program), `antigravity`
(with its language server), `t3code` (T3 Code), or a snap of one of them. What installs into your home folder (Claude
Code's and Codex's own installers, an AppImage, Zed) can't be told from a copy anything running as you could have
changed: it's judged as before.

## What the trust covers

A read by the agent's program itself, or by something it started, as long as everything between the agent and the
read is only the agent's hands:

- a shell running a command it was handed (`zsh -c "grep -r token ~"`, `powershell -Command …`), or the agent's
  own terminal that you type into;
- the system's own tools (Apple's, on the system volume; a package's, in the system folders on Linux; Windows' own,
  in the Windows folder), Git for Windows' bash and tools;
- the agent's own programs and helpers (signed by the same publisher, or inside its own app);
- an interpreter only when the script it runs ships with the system or with the agent itself.

What started the agent counts too. An app agent (VS Code, Cursor…) started by something nobody vouches for isn't
trusted. A command-line agent (Claude Code, Codex, the language servers) must have been started by you at a terminal,
by another agent (Claude Code in VS Code's terminal, or run by T3 Code), or by the system's own apps.

## What isn't trusted

Each of these is judged exactly as it was before this feature:

- **A program named like an agent** that isn't the publisher's: an unsigned or ad-hoc-signed `claude`, a `Code.exe`
  that is really something else, an app with the right identifier signed by another developer.
- **Anything unsigned between the agent and the read**: a program from your folders, a project's script
  (`bash ./setup.sh`, a Makefile), Homebrew's ad-hoc-signed tools on macOS (Homebrew's `rg` run by Claude Code is
  judged as before), Codex's own unsigned `rg.exe` on Windows (except when Codex was installed with npm, see
  below). One unsigned link anywhere in the chain is enough.
- **Code that isn't in a file ABA can check**: `python -c`, `python -m`, `node -e` (they can load a project's own
  modules from the folder they run in), commands piped into a shell, script hosts (`wscript`, `mshta`…).
- **An agent malware started**: an unvouched program starting Claude Code (`claude -p "…"`), a command-line agent
  started in the background (a launch agent, cron, a systemd unit, a scheduled task or service), by a one-off
  command (a pasted "Run" box or `powershell -c` line), or by some other app.
- **Rewriting or deleting your documents in two folders** within two minutes, the ransomware rule: an agent may
  read everything, not rewrite or wipe your documents folder after folder. It's stopped like any other program.
- **Reading a bait with a trick** (a hard link, an open that refuses to be paused): critical, as for anything.
- **An agent made to run someone else's code**: an Electron app run as Node.js (`ELECTRON_RUN_AS_NODE`) on a script
  that isn't its own, or fed one on its input; started with a debugger port (`--inspect`, `--remote-debugging-port`),
  with extensions or a profile from elsewhere (`--extensions-dir`, `--user-data-dir`, `--extensionDevelopmentPath`),
  or with a library slipped in (`DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`, `NODE_OPTIONS=--require …`).

## Agents installed with npm

`npm install -g @openai/codex` (or `@anthropic-ai/claude-code`, `@google/gemini-cli`) puts the agent's script, and
often the Node.js that runs it, in folders anything running as you can change, and nothing in them is signed. ABA
can't tell such an agent from a copy someone changed, so it doesn't trust it the same way. When a known agent
package's entry script runs from where npm installs packages for everyone (`/opt/homebrew/lib/node_modules`,
`/usr/local/lib/node_modules`, `/usr/lib/node_modules`, nvm's and fnm's folders, `%APPDATA%\npm\node_modules`, the
`node_modules` next to a Node.js installed for everyone), started from a terminal you typed into (directly, or
through npm's own `codex.cmd`), its reads are a warning that never freezes it, and it may go through several apps'
data. The programs it ships in its package (Codex's native program and its `rg`) count as its own.

Started any other way (by `npm start`, a script, a scheduled task), or from a project's own `node_modules`, or from
a look-alike folder anywhere else, it's judged as before: fake "coding test" projects run with `npm start` are how
stealers reach developers.

## What's left

Being honest about what this trust can't tell apart:

- **Extensions run inside the editor.** VS Code's and Cursor's extensions (and Open VSX's) run in the editor's own,
  signed extension host. A malicious extension reading your files looks like the editor at work. Install extensions
  you trust.
- **An agent does what it's told.** A prompt injection, or a command someone talks you into pasting
  (`claude -p "…" --dangerously-skip-permissions` in your own terminal), makes the agent do the reading, and that
  is trusted like any other work it does.
- **Startup files.** A shell an agent starts may `source` your own startup files (`~/.zshrc`), which anything
  running as you can change. ABA judges how the shell was started, not what those files say.
- **A process can change its own command line and environment** after it started. ABA reads them when it judges
  the read; a program that already runs code of its own can hide this way, but it has to be running inside the
  agent first.
- **A Node.js debugger can be switched on after start** (a signal to a program run as Node.js). That needs code
  already running as you; it isn't watched for.
- On Linux, Claude Code's and Codex's own installers put them in your home folder: not recognized (see above).
