# Sweep

Finds what's safe to delete on your Mac, explains why, and deletes it when you say so.

One file, no dependencies (Python 3.9+, which comes with Apple's Command Line Tools). Runs as you, never needs `sudo`, and only acts on things it found in your home folder (plus apps in `/Applications`, which only ever go to the Trash).

## Install

**From GitHub** (the repo is private, so the Mac needs git signed in to your GitHub account):

```sh
git clone https://github.com/gauthierpiarrette/sweep.git ~/sweep && bash ~/sweep/install.sh
```

**From another Mac at home** that already has Sweep: run `sweep share` there. It prints one line to paste into Terminal on the new Mac, something like:

```sh
curl -fsSL http://Its-Name.local:8765/install | bash
```

It only answers devices on your local network (and Tailscale), and it stops when you press Ctrl+C. If that Mac's firewall is on, allow Python to accept incoming connections when macOS asks.

**From a copy of this folder** (AirDrop, USB): `bash install.sh`.

That gives you:

- **Sweep.app** in `~/Applications`. Open it from Spotlight (⌘ Space, "Sweep"). It opens the Sweep window in your browser.
- the **`sweep` command** in `~/.local/bin` (added to your PATH if needed).

If Python is missing, the installer opens Apple's Command Line Tools installer, waits for it to finish, then carries on.

Only have `sweep.py`? `python3 sweep.py install` does the same. To remove everything: `sweep uninstall`.

### Updating

`sweep update` gets the newest Sweep from wherever it was installed from: it runs `git pull` in a clone, or downloads from the Mac you installed from (run `sweep share` there first). `sweep update --from http://Other-Mac.local:8765` or `--from ~/sweep` picks a different source.

## Use

| | |
|---|---|
| `sweep` | open the Sweep window (same as opening the app) |
| `sweep tui` | pick inside the terminal (default over SSH) |
| `sweep scan` | print the report; `--json` for scripts |
| `sweep clean` | remove every pre-selected **safe** item (asks first; `-y` skips the question, `--dry-run` only shows) |
| `sweep history` | everything Sweep has removed, from its log |
| `sweep share` | let other Macs on your network install Sweep from this one |
| `sweep update` | get the newest Sweep |

Useful options: `--min-size 100MB`, `--idle-days 60`, `--app-days 180`, `--only projects,caches`.

## What it finds

**Safe**: rebuilds itself, so it's deleted outright (that's what frees space):

- build artifacts in your projects: `node_modules`, Python virtualenvs, Rust/Maven `target`, SwiftPM `.build`, Unity `Library`, Next.js `.next`, Gradle, CocoaPods, Godot, Unreal, `__pycache__` and about 40 more
- developer caches: npm, pnpm, yarn, pip, uv, Cargo, Go, Gradle, Maven, CocoaPods, Homebrew (`brew cleanup`), Docker build cache
- app caches, including the Chromium/Electron caches inside VS Code, Slack, Discord, etc., and updater leftovers
- Xcode DerivedData, old device support files, unavailable simulators
- logs and crash reports
- in Downloads: firmware files, installers for apps you already have, archives you already extracted, byte-identical duplicates (these go to the Trash)

**Review**: your call, so these always go to the Trash (Put Back works) and are never pre-selected:

- apps you haven't opened in months, old simulator runtimes, virtual machines
- unknown installers and big downloads nobody has touched in a while
- downloaded ML models and datasets
- data left behind by apps that are no longer installed
- large files untouched for 6+ months

**Info only**: big app data Sweep will never touch (it tells you to clean it up inside the app).

## How it stays safe

- Things are found by rule, not guessed. A `node_modules` only counts if a `package.json` sits next to it, and a virtualenv needs a `pyvenv.cfg`. A virtualenv with no requirements/pyproject file is only "review".
- Folders with generic names (`build`, `dist`, `vendor`, `bin`) count as safe only if git ignores them. If git tracks them, they're never listed.
- Not pre-selected: projects you changed in the last 30 days, caches of apps that are running, and anything a running process, LaunchAgent or cron job refers to.
- Right before removing anything, each path is checked again. Sweep refuses: anything outside your home folder; anything containing a git repository; symbolic links; iCloud Drive, Photos, Mail, Messages, Keychains, `~/.ssh`, app containers; and top-level folders like Documents or Downloads themselves.
- Every action is logged to `~/Library/Logs/sweep/history.jsonl`.
- The window is a page served on `127.0.0.1` only. It needs a random per-session token, rejects other hosts and origins, can only act on items from its own scan, and stops when you close the tab.

## Notes

- The first scan may trigger macOS prompts asking to let Sweep (or your terminal) access Documents, Desktop and Downloads. Allow them so Sweep can see your projects and downloads.
- Moving things to the Trash doesn't free space until the Trash is emptied; Sweep offers to do that at the end.
- Tests: `python3 tests/test_sweep.py` builds a fake home folder and checks what gets found and what must survive.
