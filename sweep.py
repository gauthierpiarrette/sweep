#!/usr/bin/env python3
"""sweep: find what is safe to delete on a Mac, and delete it.

    sweep            open the Sweep window (a local page in your browser)
    sweep tui        pick inside the terminal instead
    sweep scan       print the report (--json for machine-readable output)
    sweep clean      remove every pre-selected safe item (asks first)
    sweep history    show what sweep removed before
    sweep install    install the `sweep` command and Sweep.app for this user

Python 3.9+ standard library only. macOS only. Never needs sudo.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import plistlib
import re
import secrets
import shutil
import subprocess
import sys
import textwrap
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

VERSION = "1.1.0"
# SWEEP_HOME points sweep at a sandbox folder (used by the test suite).
FAKE_HOME = bool(os.environ.get("SWEEP_HOME"))
HOME = os.path.realpath(os.environ.get("SWEEP_HOME") or os.path.expanduser("~"))
NOW = time.time()
DAY = 86400.0
LOG_DIR = os.path.join(HOME, "Library", "Logs", "sweep")
HISTORY = os.path.join(LOG_DIR, "history.jsonl")


def H(*parts):
    return os.path.join(HOME, *parts)


# ───────────────────────────── helpers ──────────────────────────────

def human(n):
    if n is None or n < 0:
        return "?"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            if unit in ("B", "KB"):
                return "%d %s" % (n, unit)
            return ("%.1f %s" % (n, unit)) if n < 100 else ("%d %s" % (round(n), unit))
        n /= 1000.0
    return "?"


def parse_size(s):
    m = re.fullmatch(r"\s*([\d.]+)\s*([KMGT]?)B?\s*", str(s), re.I)
    if not m:
        raise argparse.ArgumentTypeError("use a size like 50MB or 1GB")
    return int(float(m.group(1)) * {"": 1, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}[m.group(2).upper()])


def short(p):
    if p == HOME or p.startswith(HOME + "/"):
        return "~" + p[len(HOME):]
    return p


def cap(s):
    return s[:1].upper() + s[1:]


def ellipsize_left(s, width):
    if width <= 1:
        return ""
    return s if len(s) <= width else "…" + s[-(width - 1):]


def ago(days):
    if days is None:
        return ""
    if days < 1:
        return "today"
    if days < 14:
        return "%dd" % days
    if days < 60:
        return "%dw" % (days // 7)
    if days < 365:
        return "%dmo" % (days // 30)
    return "%.1fy" % (days / 365.0) if days < 730 else "%dy" % (days // 365)


def run(cmd, timeout=60, env=None):
    """Run a command; never raises. Returns (returncode, stdout, stderr)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        return 127, "", str(e)


def listdir(p):
    try:
        return sorted(os.listdir(p))
    except OSError:
        return []


def isdir(p):
    return os.path.isdir(p) and not os.path.islink(p)


def mtime(p):
    try:
        return os.stat(p, follow_symlinks=False).st_mtime
    except OSError:
        return 0.0


def newest_in(root, limit=4000, depth=3):
    """Most recent mtime inside a folder (bounded walk, ignores .DS_Store)."""
    best = mtime(root)
    seen = 0
    stack = [(root, 0)]
    while stack:
        d, lv = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    seen += 1
                    if seen > limit:
                        return best
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if e.name != ".DS_Store" and st.st_mtime > best:
                        best = st.st_mtime
                    if lv < depth and e.is_dir(follow_symlinks=False):
                        stack.append((e.path, lv + 1))
        except OSError:
            pass
    return best


def du_bytes(paths):
    """Allocated size of paths via du (fast, C). Hard links are counted once."""
    total = 0
    for i in range(0, len(paths), 200):
        chunk = [p for p in paths[i:i + 200] if os.path.lexists(p)]
        if not chunk:
            continue
        _, out, _ = run(["/usr/bin/du", "-skx", "--"] + chunk, timeout=1800)
        for line in out.splitlines():
            head = line.split("\t", 1)[0].strip()
            if head.isdigit():
                total += int(head) * 1024
    return total


def read_plist(path):
    try:
        with open(path, "rb") as f:
            data = plistlib.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9_-]+){2,}$")


# ─────────────────────────── candidates ─────────────────────────────

GROUPS = [
    ("projects", "Build artifacts in your projects",
     "Dependency folders and build outputs. Each one is recreated by the project's own install/build command."),
    ("devcaches", "Developer tool caches",
     "Download and build caches of package managers and dev tools. They refill on demand."),
    ("appcaches", "App caches",
     "Caches apps keep to load faster. Apps rebuild them; quit an app before cleaning its cache."),
    ("xcode", "Xcode & simulators",
     "Xcode build data, device symbols and simulators. Xcode recreates what it needs."),
    ("logs", "Logs & crash reports",
     "Old log files and crash reports. Only useful when debugging a past problem."),
    ("downloads", "Downloads: installers, duplicates & leftovers",
     "Installers you already used, identical copies, extracted archives and old downloads. Everything here goes to the Trash."),
    ("models", "ML models & datasets",
     "Downloaded models and datasets. They download again when code asks for them, but they can be big."),
    ("apps", "Apps you haven't opened in a while",
     "Judged from when macOS last read each app. Moving an app to the Trash leaves your documents alone."),
    ("vms", "Virtual machines & emulators",
     "Whole virtual machines and emulator images. Deleting one deletes everything inside it."),
    ("leftovers", "Data left by uninstalled apps",
     "App data folders named after an app ID that no installed app has."),
    ("large", "Large files untouched for months",
     "Big files nobody has opened or changed in a long time. Your call: they go to the Trash."),
    ("trash", "Trash",
     "Things you already deleted. Emptying the Trash is permanent."),
    ("info", "Big app data (info only)",
     "Large app data folders sweep will not touch. Clean them up from inside the app."),
]
GROUP_ORDER = {g: i for i, (g, _, _) in enumerate(GROUPS)}
GROUP_TITLE = {g: t for g, t, _ in GROUPS}
GROUP_HELP = {g: h for g, _, h in GROUPS}


@dataclass
class Cand:
    group: str
    title: str
    paths: list = field(default_factory=list)
    where: str = ""
    reason: str = ""
    restore: str = ""
    tier: str = "safe"          # safe | review | info
    action: str = "delete"      # delete | trash | command | empty_trash | none
    command: list = None
    size: int = -1              # -1 = measure with du
    age: float = None           # days
    age_label: str = ""
    tag: str = ""               # short badge shown on the row
    warn: str = ""              # longer warning in the detail panel
    block: bool = False         # never pre-select
    min_size: int = None
    checks: dict = field(default_factory=dict)   # path -> marker that must still exist
    chmod: bool = False
    default: bool = False
    selected: bool = False
    id: str = ""

    def to_json(self):
        return {
            "group": self.group, "title": self.title, "paths": self.paths, "size": self.size,
            "tier": self.tier, "action": self.action, "command": self.command,
            "selected_by_default": self.default, "reason": self.reason, "restore": self.restore,
            "warning": self.warn, "age_days": None if self.age is None else round(self.age, 1),
        }


class Collector:
    def __init__(self):
        self.items = []
        self.errors = []
        self.status = {}
        self.lock = threading.Lock()

    def add(self, c):
        with self.lock:
            self.items.append(c)


# ───────────────────────── environment facts ─────────────────────────

class Env:
    """What is installed, what is running, and what is referenced by agents/cron."""

    def __init__(self):
        self.apps = {}            # bundle id -> {name, path, exe}
        self.app_names = {}       # normalized name -> bundle id
        self.running_ids = set()
        self.running_names = set()
        self.running_paths = set()
        self.proc_text = ""
        self.agent_text = ""
        self.git = None
        self.xcode = False
        self.unity_used = {}      # editor version -> project dir
        self.projects_done = threading.Event()

    def load(self):
        for fn in (self._apps, self._running, self._agents, self._tools):
            try:
                fn()
            except Exception:
                pass
        return self

    def _add_app(self, p):
        info = read_plist(os.path.join(p, "Contents", "Info.plist"))
        bid = info.get("CFBundleIdentifier")
        if not isinstance(bid, str) or not bid:
            return
        name = info.get("CFBundleDisplayName") or info.get("CFBundleName") or os.path.basename(p)[:-4]
        self.apps.setdefault(bid, {"name": str(name), "path": p, "exe": str(info.get("CFBundleExecutable", ""))})
        for nm in (str(name), os.path.basename(p)[:-4]):
            if len(norm(nm)) >= 3:
                self.app_names.setdefault(norm(nm), bid)

    def _apps(self):
        roots = ["/Applications", "/Applications/Utilities", "/System/Applications",
                 "/System/Applications/Utilities", H("Applications")]
        for r in roots:
            for n in listdir(r):
                p = os.path.join(r, n)
                if n.endswith(".app"):
                    self._add_app(p)
                elif r in ("/Applications", H("Applications")) and isdir(p):
                    for n2 in listdir(p):
                        if n2.endswith(".app"):
                            self._add_app(os.path.join(p, n2))

    def _running(self):
        _, out, _ = run(["/bin/ps", "-axww", "-o", "args="], timeout=15)
        self.proc_text = out
        for m in re.finditer(r"(/[^\n]*?\.app)/Contents/MacOS/", out):
            self.running_paths.add(m.group(1))
        for p in self.running_paths:
            info = read_plist(os.path.join(p, "Contents", "Info.plist"))
            if info.get("CFBundleIdentifier"):
                self.running_ids.add(str(info["CFBundleIdentifier"]))
            for k in ("CFBundleName", "CFBundleExecutable"):
                if info.get(k):
                    self.running_names.add(norm(str(info[k])))
            self.running_names.add(norm(os.path.basename(p)[:-4]))
        _, out, _ = run(["/usr/bin/lsappinfo", "list"], timeout=15)
        self.running_ids |= set(re.findall(r'bundleID="([^"]+)"', out))
        for m in re.finditer(r'^\s*\d+\)\s+"([^"]+)"', out, re.M):
            self.running_names.add(norm(m.group(1)))

    def _agents(self):
        texts = []
        for d in (H("Library", "LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
            for n in listdir(d):
                if n.endswith(".plist"):
                    data = read_plist(os.path.join(d, n))
                    if data:
                        texts.append(json.dumps(data, default=str, ensure_ascii=False))
        rc, out, _ = run(["/usr/bin/crontab", "-l"], timeout=5)
        if rc == 0:
            texts.append(out)
        self.agent_text = "\n".join(texts)

    def _tools(self):
        rc, out, _ = run(["/usr/bin/xcode-select", "-p"], timeout=5)
        dev_tools = rc == 0
        self.xcode = dev_tools and ".app/Contents/Developer" in out
        git = shutil.which("git")
        # /usr/bin/git is a stub that pops an installer dialog when the Command Line Tools are missing.
        if git and os.path.realpath(git) == "/usr/bin/git" and not dev_tools:
            git = None
        self.git = git

    def is_running(self, bid=None, name=None, path=None):
        if bid and bid in self.running_ids:
            return True
        if name and norm(name) in self.running_names:
            return True
        if name and len(norm(name)) >= 4:
            nn = norm(name)
            if any(norm(os.path.basename(p)[:-4]).startswith(nn) for p in self.running_paths):
                return True
        if path and path in self.running_paths:
            return True
        return False

    def in_use(self, path):
        """Return why `path` must not be removed right now, or ''."""
        pat = re.compile(re.escape(path) + r"(?=[/\s\"']|$)", re.M)
        if pat.search(self.agent_text):
            return "referenced by a LaunchAgent or cron job"
        if pat.search(self.proc_text):
            return "used by a running process"
        return ""

    def app_for(self, name):
        """Map a cache/support folder name to (display name, bundle id, installed?)."""
        bid = name[:-7] if name.endswith(".ShipIt") else name
        if bid in self.apps:
            return self.apps[bid]["name"], bid, True
        if BUNDLE_ID_RE.match(bid):
            vendor = ".".join(bid.split(".")[:2]) + "."
            installed = any(k.startswith(vendor) for k in self.apps)
            return bid, bid, installed
        nb = self.app_names.get(norm(bid))
        if nb:
            return self.apps[nb]["name"], nb, True
        return name, None, None


# ─────────────────────────── projects walk ───────────────────────────

class Rule:
    __slots__ = ("label", "restore", "markers", "ambiguous")

    def __init__(self, label, restore, markers=(), ambiguous=False):
        self.label, self.restore, self.markers, self.ambiguous = label, restore, markers, ambiguous


R = Rule
JS = ("package.json",)
PY = ("pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "requirements.txt", "uv.lock", "poetry.lock",
      "environment.yml", "environment.yaml")
GRADLE = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
DOTNET = ("*.csproj", "*.fsproj", "*.vbproj", "*.sln")
UNITY = ("ProjectSettings&Assets",)

RULES = {
    "node_modules": [R("node_modules", "run npm, pnpm or yarn install", JS)],
    ".next": [R("Next.js build cache", "run next dev or next build", JS)],
    ".nuxt": [R("Nuxt build", "run nuxt dev", JS)],
    ".svelte-kit": [R("SvelteKit build", "run vite dev or vite build", JS)],
    ".turbo": [R("Turborepo cache", "the next turbo run refills it", JS)],
    ".parcel-cache": [R("Parcel cache", "the next parcel build refills it", JS)],
    ".angular": [R("Angular cache", "the next ng build refills it", ("angular.json",))],
    ".docusaurus": [R("Docusaurus cache", "the next docusaurus build refills it", JS)],
    ".expo": [R("Expo local state", "the next expo start recreates it", JS)],
    "dist": [R("build output (dist)", "run your build again", JS + PY + ("Cargo.toml",), True)],
    "build": [R("build output (build)", "run your build again",
                JS + PY + GRADLE + ("CMakeLists.txt", "pubspec.yaml", "*.xcodeproj", "meson.build", "build.zig"), True)],
    "out": [R("build output (out)", "run your build again", JS, True)],
    "coverage": [R("test coverage report", "run your tests again", JS + PY, True)],
    "storybook-static": [R("Storybook build", "run build-storybook", JS, True)],
    "target": [R("Rust build (target)", "run cargo build", ("Cargo.toml",)),
               R("Maven build (target)", "run mvn package", ("pom.xml",)),
               R("sbt build (target)", "run sbt compile", ("build.sbt",))],
    ".build": [R("SwiftPM build (.build)", "run swift build", ("Package.swift",))],
    "DerivedData": [R("Xcode DerivedData", "the next Xcode build recreates it", ("*.xcodeproj", "*.xcworkspace"))],
    "Pods": [R("CocoaPods (Pods)", "run pod install", ("Podfile",))],
    ".gradle": [R("Gradle project cache", "the next Gradle build recreates it", GRADLE + ("gradlew",))],
    ".cxx": [R("Android native build (.cxx)", "the next Gradle build recreates it", GRADLE)],
    ".dart_tool": [R("Dart/Flutter tool cache", "run flutter pub get", ("pubspec.yaml",))],
    "Library": [R("Unity Library (import cache)", "Unity rebuilds it when you open the project (first open is slow)", UNITY)],
    "Temp": [R("Unity Temp", "Unity recreates it", UNITY)],
    "obj": [R("Unity obj", "Unity recreates it", UNITY), R(".NET obj", "run dotnet build", DOTNET)],
    "bin": [R(".NET bin", "run dotnet build", DOTNET, True)],
    ".godot": [R("Godot import cache", "Godot reimports when you open the project", ("project.godot",))],
    ".import": [R("Godot import cache", "Godot reimports when you open the project", ("project.godot",))],
    "Intermediate": [R("Unreal Intermediate", "Unreal Editor rebuilds it", ("*.uproject", "*.uplugin"))],
    "DerivedDataCache": [R("Unreal DerivedDataCache", "Unreal Editor rebuilds it", ("*.uproject",))],
    ".pytest_cache": [R("pytest cache", "pytest recreates it on the next run")],
    ".mypy_cache": [R("mypy cache", "mypy recreates it on the next run")],
    ".ruff_cache": [R("ruff cache", "ruff recreates it on the next run")],
    ".tox": [R("tox environments", "tox recreates them", ("tox.ini",) + PY)],
    ".nox": [R("nox sessions", "nox recreates them", ("noxfile.py",))],
    ".hypothesis": [R("Hypothesis database", "recreated on the next test run")],
    "_build": [R("Elixir build", "run mix compile", ("mix.exs",)), R("OCaml build", "run dune build", ("dune-project",))],
    "deps": [R("Elixir deps", "run mix deps.get", ("mix.exs",))],
    ".elixir_ls": [R("ElixirLS cache", "your editor recreates it", ("mix.exs",))],
    ".stack-work": [R("Stack build", "run stack build", ("stack.yaml",))],
    "dist-newstyle": [R("Cabal build", "run cabal build", ("cabal.project", "*.cabal"))],
    ".zig-cache": [R("Zig cache", "run zig build", ("build.zig",))],
    "zig-cache": [R("Zig cache", "run zig build", ("build.zig",))],
    "zig-out": [R("Zig output", "run zig build", ("build.zig",), True)],
    ".terraform": [R("Terraform providers", "run terraform init", ("*.tf",))],
    ".aws-sam": [R("AWS SAM build", "run sam build", ("template.yaml", "template.yml", "samconfig.toml"))],
    "vendor": [R("Composer vendor", "run composer install", ("composer.json",), True),
               R("Go vendor", "run go mod vendor", ("go.mod",), True)],
}
VENV_RE = re.compile(r"^\.?(venv|env|virtualenv)([-_.]?\w*)$|venv$", re.I)
PKG_EXT = (".app", ".framework", ".bundle", ".plugin", ".kext", ".photoslibrary", ".musiclibrary", ".tvlibrary",
           ".imovielibrary", ".fcpbundle", ".logicx", ".band", ".xcarchive", ".pvm", ".vmwarevm", ".utm",
           ".sparsebundle", ".dsym", ".appex", ".xpc", ".prefpane", ".qlgenerator", ".mdimporter", ".docset",
           ".photolibrary", ".aplibrary", ".migratedphotolibrary", ".lrdata", ".lrcat-data", ".avd")
NO_DESCEND = {".git", ".hg", ".svn", "node_modules", ".Trash", ".Spotlight-V100", ".fseventsd"}
SKIP_TOP = {"Library", ".Trash", "Applications", "Public", "Pictures", "Music",
            "VirtualBox VMs", "Parallels", "Virtual Machines.localized"}
MAX_DEPTH = 12


def has_marker(names, markers):
    for m in markers:
        if "&" in m:
            parts = m.split("&")
            if all(x in names for x in parts):
                return parts[0]
        elif m.startswith("*"):
            for n in names:
                if n.endswith(m[1:]):
                    return n
        elif m in names:
            return m
    return None


def classify(d, name, names, path):
    """Return (Rule, marker or None, kind) if `path` is a regenerable artifact, else None."""
    if VENV_RE.search(name) and (os.path.exists(os.path.join(path, "pyvenv.cfg"))
                                 or os.path.isdir(os.path.join(path, "conda-meta"))):
        mk = has_marker(names, PY) or next(
            (n for n in sorted(names) if n.startswith("requirements") and n.endswith(".txt")), None)
        return R("Python virtualenv", "recreate it with uv sync, poetry install or pip install -r requirements.txt"), mk, "venv"
    if name.startswith("cmake-build-") and "CMakeLists.txt" in names:
        return R("CMake build", "run cmake again"), "CMakeLists.txt", ""
    if name == "bundle" and os.path.basename(d) == "vendor":
        gem = os.path.join(os.path.dirname(d), "Gemfile")
        if os.path.exists(gem):
            return R("Bundler gems (vendor/bundle)", "run bundle install"), gem, ""
    for rule in RULES.get(name, ()):
        if not rule.markers:
            return rule, None, ""
        mk = has_marker(names, rule.markers)
        if mk:
            return rule, mk, ""
    return None


class Walker:
    def __init__(self, opts):
        self.opts = opts
        self.artifacts = []    # (path, project dir, rule, marker, kind, repo)
        self.pycache = []
        self.large = []        # (path, bytes, last touched)
        self.activity = {}     # project dir -> newest mtime in its tree
        self.unity = {}        # editor version -> project dir
        self.dirs = 0
        self.no_large = (H("Downloads") + "/",)

    def walk(self, d, depth, repo):
        self.dirs += 1
        try:
            with os.scandir(d) as it:
                entries = list(it)
        except OSError:
            return 0.0
        names = {e.name for e in entries}
        newest = 0.0
        if ".git" in names:
            repo = d
            for f in ("index", "HEAD", "FETCH_HEAD", os.path.join("logs", "HEAD")):
                newest = max(newest, mtime(os.path.join(d, ".git", f)))
        if "ProjectSettings" in names and "Assets" in names:
            try:
                with open(os.path.join(d, "ProjectSettings", "ProjectVersion.txt"), errors="replace") as f:
                    m = re.search(r"m_EditorVersion:\s*(\S+)", f.read())
                if m:
                    self.unity.setdefault(m.group(1), d)
            except OSError:
                pass
        has_art = False
        for e in entries:
            n = e.name
            try:
                if e.is_symlink():
                    continue
                if e.is_dir():
                    if n == "__pycache__":
                        self.pycache.append(e.path)
                        continue
                    hit = classify(d, n, names, e.path)
                    if hit:
                        rule, marker, kind = hit
                        self.artifacts.append((e.path, d, rule, marker, kind, repo))
                        has_art = True
                        newest = max(newest, mtime(e.path))
                        continue
                    if n in NO_DESCEND or n.lower().endswith(PKG_EXT) or depth >= MAX_DEPTH:
                        continue
                    newest = max(newest, self.walk(e.path, depth + 1, repo))
                elif e.is_file():
                    st = e.stat(follow_symlinks=False)
                    if n != ".DS_Store" and st.st_mtime > newest:
                        newest = st.st_mtime
                    if st.st_blocks * 512 >= self.opts.large_size and not e.path.startswith(self.no_large):
                        self.large.append((e.path, st.st_blocks * 512, max(st.st_mtime, st.st_atime)))
            except OSError:
                continue
        if has_art:
            self.activity[d] = newest
        return newest


def git_state(env, repo, path):
    rel = os.path.relpath(path, repo)
    try:
        r = subprocess.run([env.git, "-C", repo, "ls-files", "--error-unmatch", "--", rel],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if r.returncode == 0:
            return "tracked"
        r = subprocess.run([env.git, "-C", repo, "check-ignore", "-q", "--", rel],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if r.returncode == 0:
            return "ignored"
        return "untracked" if r.returncode == 1 else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


LARGE_KINDS = [
    ((".mov", ".mp4", ".mkv", ".avi", ".m4v", ".webm", ".mts", ".braw", ".r3d"), "video"),
    ((".vdi", ".vmdk", ".qcow2", ".img", ".dmg", ".iso", ".vhd", ".vhdx", ".raw"), "disk image"),
    ((".zip", ".tar", ".gz", ".tgz", ".xz", ".7z", ".rar", ".zst", ".bz2"), "archive"),
    ((".pt", ".pth", ".ckpt", ".safetensors", ".gguf", ".onnx", ".h5", ".bin", ".pb", ".mlmodel"), "model weights"),
    ((".csv", ".parquet", ".jsonl", ".json", ".arrow", ".npy", ".npz", ".tfrecord", ".feather"), "dataset"),
    ((".sql", ".dump", ".db", ".sqlite", ".sqlite3", ".bak"), "database or dump"),
    ((".wav", ".aif", ".aiff", ".flac"), "audio"),
    ((".psd", ".psb", ".blend", ".kra", ".tif", ".tiff"), "project file"),
]


def large_kind(name):
    low = name.lower()
    for exts, kind in LARGE_KINDS:
        if low.endswith(exts):
            return kind
    return "file"


def scan_projects(env, opts, out):
    try:
        w = Walker(opts)
        roots = []
        for n in listdir(HOME):
            p = H(n)
            if n in SKIP_TOP or not isdir(p):
                continue
            if n.startswith("."):
                # Hidden home folders are tool installs (~/.vscode, ~/.cargo …): only walk them
                # when they hold a git checkout, i.e. a real project.
                if not (os.path.exists(os.path.join(p, ".git")) or
                        any(os.path.exists(os.path.join(p, c, ".git")) for c in listdir(p)[:200])):
                    continue
            roots.append(p)

        def progress():
            while not done.is_set():
                out.status["projects"] = "%s folders" % format(w.dirs, ",")
                done.wait(0.2)
        done = threading.Event()
        threading.Thread(target=progress, daemon=True).start()
        for r in roots:
            w.walk(r, 1, None)
        done.set()
        env.unity_used = w.unity
        env.projects_done.set()

        def build(item):
            path, proj, rule, marker, kind, repo = item
            tier, reason, warn, tag, block = "safe", "", "", "", False
            if kind == "venv":
                reason = "Python virtual environment. Packages can be reinstalled from the project's dependency file."
                if not marker:
                    tier = "review"
                    reason = ("Python virtual environment, but no requirements/pyproject file sits next to it, "
                              "so recreating it may take some work.")
            else:
                reason = "Generated by your tools, not written by you. %s." % cap(rule.restore)
            state = git_state(env, repo, path) if (repo and env.git) else None
            if state == "tracked":
                return None          # committed to git: source, not an artifact
            if rule.ambiguous:
                if state == "ignored":
                    reason = "Build output that git ignores in this repository. %s." % cap(rule.restore)
                else:
                    tier = "review"
                    reason = ("Looks like build output (%s), but it isn't git-ignored here, so check it "
                              "isn't something you made by hand." % rule.label)
            use = env.in_use(path)
            if use:
                tier, block, tag = "review", True, "in use"
                warn = "This folder is %s. Deleting it would break that." % use
            idle = (NOW - w.activity.get(proj, NOW)) / DAY
            if idle < opts.idle_days and not use:
                block, tag = True, "active %s" % ago(idle)
                warn = ("Project was changed %s ago. Not selected by default: you'd have to rebuild "
                        "before working on it again." % ago(idle))
            checks = {path: os.path.join(proj, marker) if not os.path.isabs(marker) else marker} if marker else {}
            return Cand("projects", rule.label, [path], where=short(proj), reason=reason,
                        restore=cap(rule.restore) + ".",
                        tier=tier, age=idle, age_label="idle", tag=tag, warn=warn, block=block, checks=checks)

        with ThreadPoolExecutor(8) as ex:
            for c in ex.map(build, w.artifacts):
                if c:
                    out.add(c)
        if w.pycache:
            out.add(Cand("projects", "Python bytecode caches (__pycache__ ×%d)" % len(w.pycache), list(w.pycache),
                         where="across your projects",
                         reason="Compiled .pyc files. Python writes them again the next time code is imported.",
                         restore="Automatic."))
        for path, size, touched in w.large:
            days = (NOW - touched) / DAY
            if days < opts.large_days:
                continue
            out.add(Cand("large", os.path.basename(path), [path], where=short(os.path.dirname(path)),
                         reason="A %s nobody has opened or changed in %s." % (large_kind(path), ago(days)),
                         restore="Put Back from the Trash.", tier="review", action="trash", size=size,
                         age=days, age_label="untouched"))
    finally:
        env.projects_done.set()


# ───────────────────────────── caches ───────────────────────────────

DEV, APP, MOD = "devcaches", "appcaches", "models"
KNOWN_CACHES = {   # name in ~/Library/Caches or ~/.cache -> (label, group, tier, restore)
    "pip": ("pip download cache", DEV, "safe", "pip downloads packages again when needed."),
    "pypoetry": ("Poetry cache", DEV, "safe", "Poetry downloads again when needed."),
    "pipenv": ("Pipenv cache", DEV, "safe", "Pipenv downloads again when needed."),
    "uv": ("uv cache", DEV, "safe", "uv downloads again when needed."),
    "Yarn": ("Yarn cache", DEV, "safe", "Yarn downloads again when needed."),
    "yarn": ("Yarn cache", DEV, "safe", "Yarn downloads again when needed."),
    "pnpm": ("pnpm cache", DEV, "safe", "pnpm downloads again when needed."),
    "node-gyp": ("node-gyp headers", DEV, "safe", "Downloaded again on the next native build."),
    "electron": ("Electron downloads", DEV, "safe", "Downloaded again on the next install."),
    "electron-builder": ("electron-builder cache", DEV, "safe", "Downloaded again on the next build."),
    "ms-playwright": ("Playwright browsers", DEV, "safe", "Run: npx playwright install."),
    "Cypress": ("Cypress binaries", DEV, "safe", "Run: npx cypress install."),
    "puppeteer": ("Puppeteer browsers", DEV, "safe", "Reinstalled by puppeteer on next install."),
    "selenium": ("Selenium drivers", DEV, "safe", "Downloaded again by Selenium Manager."),
    "go-build": ("Go build cache", DEV, "safe", "Rebuilt by the next go build."),
    "golangci-lint": ("golangci-lint cache", DEV, "safe", "Rebuilt on the next lint run."),
    "CocoaPods": ("CocoaPods cache", DEV, "safe", "Downloaded again by pod install."),
    "org.carthage.CarthageKit": ("Carthage cache", DEV, "safe", "Downloaded again by Carthage."),
    "org.swift.swiftpm": ("SwiftPM cache", DEV, "safe", "Downloaded again by the next swift build."),
    "JetBrains": ("JetBrains IDE caches", DEV, "safe", "IDEs rebuild their indexes on next open."),
    "deno": ("Deno cache", DEV, "safe", "Deno downloads again when needed."),
    "bazel": ("Bazel cache", DEV, "safe", "Rebuilt by the next bazel build."),
    "pre-commit": ("pre-commit hook environments", DEV, "safe", "Reinstalled on the next pre-commit run."),
    "typescript": ("TypeScript cache", DEV, "safe", "Recreated by the editor."),
    "vscode-cpptools": ("VS Code C/C++ IntelliSense cache", DEV, "safe", "Recreated by the extension."),
    "composer": ("Composer cache", DEV, "safe", "Composer downloads again when needed."),
    "sccache": ("sccache compiler cache", DEV, "safe", "Refilled by the next builds."),
    "ccache": ("ccache compiler cache", DEV, "safe", "Refilled by the next builds."),
    "Coursier": ("Coursier (Scala) cache", DEV, "safe", "Downloaded again when needed."),
    "matplotlib": ("matplotlib font cache", DEV, "safe", "Rebuilt on next import."),
    "com.apple.dt.Xcode": ("Xcode cache", "xcode", "safe", "Xcode recreates it."),
    "huggingface": ("Hugging Face models & datasets", MOD, "review", "Downloaded again when code asks for the model."),
    "torch": ("PyTorch hub models", MOD, "review", "Downloaded again on demand."),
    "whisper": ("Whisper models", MOD, "review", "Downloaded again on demand."),
    "lm-studio": ("LM Studio models", MOD, "review", "Download them again in LM Studio."),
    "kagglehub": ("Kaggle datasets", MOD, "review", "Downloaded again on demand."),
}
SKIP_CACHES = {"Homebrew", "CloudKit", "FamilyCircle", "GeoServices", "PassKit", "Metadata", "TemporaryItems",
               "SiriTTS", "sweep", "familycircled", "AMSDataMigratorTool", "SpeechModelCache"}
APPLE_PREFIXES = ("com.apple.", "apple")


def D(rel, label, group, tier, restore, app=None, chmod=False):
    return (rel, label, group, tier, restore, app, chmod)


DEV_PATHS = [
    D(".npm/_cacache", "npm cache", DEV, "safe", "npm downloads packages again when needed."),
    D(".npm/_npx", "npx cache", DEV, "safe", "npx downloads again on next use."),
    D(".yarn/berry/cache", "Yarn cache", DEV, "safe", "Yarn downloads again when needed."),
    D("Library/pnpm/store", "pnpm store", DEV, "safe", "pnpm downloads again; existing node_modules keep working."),
    D(".pnpm-store", "pnpm store", DEV, "safe", "pnpm downloads again; existing node_modules keep working."),
    D(".local/share/pnpm/store", "pnpm store", DEV, "safe", "pnpm downloads again when needed."),
    D(".bun/install/cache", "Bun cache", DEV, "safe", "Bun downloads again when needed."),
    D("go/pkg/mod", "Go module cache", DEV, "safe", "Go downloads modules again on the next build.", chmod=True),
    D(".cargo/registry/cache", "Cargo crate archives", DEV, "safe", "Cargo downloads crates again when needed."),
    D(".cargo/registry/src", "Cargo crate sources", DEV, "safe", "Cargo unpacks crates again when needed."),
    D(".cargo/git/checkouts", "Cargo git checkouts", DEV, "safe", "Cargo checks them out again when needed."),
    D(".cargo/git/db", "Cargo git database", DEV, "safe", "Cargo fetches again when needed."),
    D(".gradle/caches", "Gradle caches", DEV, "safe", "Gradle downloads again on the next build."),
    D(".gradle/wrapper/dists", "Gradle distributions", DEV, "safe", "The wrapper downloads Gradle again."),
    D(".gradle/daemon", "Gradle daemon logs", DEV, "safe", "Recreated automatically."),
    D(".m2/repository", "Maven repository", DEV, "safe", "Maven downloads dependencies again."),
    D(".ivy2/cache", "Ivy cache", DEV, "safe", "Downloaded again when needed."),
    D(".sbt/boot", "sbt boot cache", DEV, "safe", "Downloaded again when needed."),
    D(".nuget/packages", "NuGet packages", DEV, "safe", "dotnet restore downloads them again."),
    D(".android/cache", "Android SDK cache", DEV, "safe", "Recreated by the SDK tools."),
    D(".conda/pkgs", "Conda package cache", DEV, "safe", "Conda downloads again (or run conda clean -a)."),
    D("miniconda3/pkgs", "Conda package cache", DEV, "safe", "Conda downloads again (or run conda clean -a)."),
    D("anaconda3/pkgs", "Conda package cache", DEV, "safe", "Conda downloads again (or run conda clean -a)."),
    D("miniforge3/pkgs", "Conda package cache", DEV, "safe", "Conda downloads again (or run conda clean -a)."),
    D("mambaforge/pkgs", "Conda package cache", DEV, "safe", "Conda downloads again (or run conda clean -a)."),
    D("micromamba/pkgs", "Micromamba package cache", DEV, "safe", "Downloaded again when needed."),
    D(".pub-cache", "Dart/Flutter pub cache", DEV, "safe", "Run flutter pub get."),
    D(".cocoapods/repos", "CocoaPods spec repos", DEV, "safe", "Cloned again by pod install."),
    D(".terraform.d/plugin-cache", "Terraform plugin cache", DEV, "safe", "terraform init downloads again."),
    D(".minikube/cache", "minikube cache", DEV, "safe", "Downloaded again when needed."),
    D(".platformio/.cache", "PlatformIO cache", DEV, "safe", "Downloaded again when needed."),
    D("Library/Unity/cache", "Unity package cache", DEV, "safe", "Unity downloads packages again."),
    D("Library/Unity/Asset Store-5.x", "Unity Asset Store downloads", DEV, "review", "Download them again from the Asset Store."),
    D("Library/Application Support/Steam/steamapps/shadercache", "Steam shader cache", APP, "safe",
      "Rebuilt when games launch.", app="com.valvesoftware.steam"),
    D("Library/Application Support/Steam/config/htmlcache", "Steam web cache", APP, "safe",
      "Rebuilt by Steam.", app="com.valvesoftware.steam"),
    D("Library/Application Support/Adobe/Common/Media Cache Files", "Adobe media cache", APP, "safe",
      "Premiere / After Effects rebuild it."),
    D("Library/Application Support/Adobe/Common/Media Cache", "Adobe media cache database", APP, "safe",
      "Premiere / After Effects rebuild it."),
    D("Library/Application Support/Spotify/PersistentCache", "Spotify cache", APP, "safe",
      "Spotify streams again; offline downloads must be downloaded again.", app="com.spotify.client"),
    D("Library/Android/sdk/system-images", "Android emulator system images", "vms", "review",
      "Reinstall them from Android Studio's SDK Manager."),
    D(".ollama/models", "Ollama models", MOD, "review", "ollama pull <model>."),
    D(".lmstudio/models", "LM Studio models", MOD, "review", "Download them again in LM Studio."),
    D(".keras/datasets", "Keras datasets", MOD, "review", "Downloaded again on demand."),
    D(".keras/models", "Keras models", MOD, "review", "Downloaded again on demand."),
    D("scikit_learn_data", "scikit-learn datasets", MOD, "review", "Downloaded again on demand."),
    D("nltk_data", "NLTK data", MOD, "review", "nltk.download() fetches it again."),
    D(".vagrant.d/boxes", "Vagrant boxes", "vms", "review", "Vagrant downloads boxes again."),
]
CHROMIUM = ("Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
            "GraphiteDawnCache", "ShaderCache", "GrShaderCache", "CachedData", "CachedExtensionVSIXs",
            "component_crx_cache")
CHROMIUM_MARKERS = {"Local State", "Preferences", "Cookies", "Local Storage", "Session Storage", "IndexedDB",
                    "Network Persistent State", "TransportSecurity", "Network"}
APP_SUPPORT_SKIP = {"MobileSync", "AddressBook", "CallHistoryDB", "CallHistoryTransactions", "Knowledge",
                    "FileProvider", "CloudDocs", "Dock", "iCloud", "CrashReporter", "SyncServices",
                    "DifferentialPrivacy", "AppleMediaServices", "sweep"}


def scan_caches(env, opts, out):
    def app_cache(base, name, p):
        k = KNOWN_CACHES.get(name)
        if k:
            label, group, tier, restore = k
            c = Cand(group, label, [p], where=short(base), tier=tier, restore=restore,
                     reason="Cache folder of a developer tool." if group == DEV else
                     ("Downloaded model/data files." if group == MOD else "Cache folder."))
            return c
        disp, bid, installed = env.app_for(name)
        if base == H(".cache"):
            return Cand(DEV, "%s cache" % name, [p], where=short(base),
                        reason="Lives in ~/.cache, which by convention only holds data a tool can recreate.",
                        restore="Recreated by the tool that made it.")
        if name.endswith(".ShipIt"):
            c = Cand(APP, "%s update leftovers" % disp, [p], where=short(base),
                     reason="Installer files downloaded by a past auto-update.",
                     restore="Not needed; the next update downloads what it needs.")
        else:
            c = Cand(APP, "%s cache" % disp, [p], where=short(base),
                     reason="Cache the app keeps to load faster.",
                     restore="The app rebuilds it as needed.")
        if installed is False:
            c.reason += " The app doesn't seem to be installed anymore."
        if env.is_running(bid=bid, name=disp):
            c.block, c.tag = True, "running"
            c.warn = "%s is running. Quit it first, then clean." % disp
        return c

    base = H("Library", "Caches")
    for n in listdir(base):
        p = os.path.join(base, n)
        if not isdir(p) and not os.path.isfile(p):
            continue
        if os.path.islink(p) or n in SKIP_CACHES or (n.startswith(APPLE_PREFIXES) and n not in KNOWN_CACHES):
            continue
        out.add(app_cache(base, n, p))
    base = H(".cache")
    for n in listdir(base):
        p = os.path.join(base, n)
        if os.path.islink(p) or n.startswith("."):
            continue
        out.add(app_cache(base, n, p))
    for rel, label, group, tier, restore, app, chmod in DEV_PATHS:
        p = H(*rel.split("/"))
        if not isdir(p):
            continue
        c = Cand(group, label, [p], where=short(os.path.dirname(p)), tier=tier, restore=restore, chmod=chmod,
                 reason={DEV: "Cache folder of a developer tool.", APP: "Cache folder.",
                         MOD: "Downloaded model/data files.", "vms": "Emulator / VM images."}.get(group, ""))
        if app and env.is_running(bid=app):
            c.block, c.tag, c.warn = True, "running", "The app is running. Quit it first, then clean."
        out.add(c)

    # Chromium / Electron caches inside ~/Library/Application Support/<App>
    base = H("Library", "Application Support")
    for app in listdir(base):
        root = os.path.join(base, app)
        if not isdir(root) or app.startswith(APPLE_PREFIXES) or app in APP_SUPPORT_SKIP:
            continue
        found = []
        level = [root]
        for _ in range(3):
            nxt = []
            for d in level:
                names = set(listdir(d))
                hits = [h for h in CHROMIUM if h in names and isdir(os.path.join(d, h))]
                if hits and (names & CHROMIUM_MARKERS or len(hits) >= 2):
                    found += [os.path.join(d, h) for h in hits]
                    sw = os.path.join(d, "Service Worker", "CacheStorage")
                    if isdir(sw):
                        found.append(sw)
                nxt += [os.path.join(d, n) for n in names
                        if n not in CHROMIUM and isdir(os.path.join(d, n))][:60]
            level = nxt
        if not found:
            continue
        disp, bid, _ = env.app_for(app)
        c = Cand(APP, "%s web-engine caches" % disp, found, where=short(root),
                 reason="Chromium/Electron caches (HTTP cache, compiled scripts, GPU shaders). "
                        "The app recreates them on its next launch.",
                 restore="Automatic on the app's next launch.")
        if env.is_running(bid=bid, name=app) or env.is_running(name=disp):
            c.block, c.tag = True, "running"
            c.warn = "%s is running. Quit it first, then clean." % disp
        out.add(c)

    # Stray Chromium cache folders some apps drop straight into the home folder
    stray = [H(n) for n in ("GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "Code Cache",
                            "ShaderCache", "GrShaderCache") if isdir(H(n))]
    if stray:
        out.add(Cand(APP, "Stray app cache folders in your home folder", stray, where="~",
                     reason="GPU/shader caches an app created in your home folder by mistake.",
                     restore="Recreated (in the wrong place) if that app runs again."))


def scan_logs(env, opts, out):
    base = H("Library", "Logs")
    paths = [os.path.join(base, n) for n in listdir(base) if n != "sweep" and not os.path.islink(os.path.join(base, n))]
    if paths:
        out.add(Cand("logs", "App logs & crash reports", paths, where=short(base),
                     reason="Log files and crash reports written by apps. Only useful when debugging a past problem.",
                     restore="Apps start new logs automatically."))


def scan_leftovers(env, opts, out):
    base = H("Library", "Application Support")
    for n in listdir(base):
        p = os.path.join(base, n)
        if not isdir(p) or not BUNDLE_ID_RE.match(n) or n.lower().startswith(APPLE_PREFIXES):
            continue
        _, bid, installed = env.app_for(n)
        if installed or env.is_running(bid=n) or env.in_use(p):
            continue
        out.add(Cand("leftovers", n, [p], where=short(base), tier="review", action="trash",
                     reason="Named after the app ID %s, but no installed app has that ID or vendor." % n,
                     restore="Put Back from the Trash.", age=(NOW - newest_in(p, 2000, 2)) / DAY,
                     age_label="changed"))


# ───────────────────────── xcode / brew / docker ─────────────────────

def version_key(name):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", name)
    return tuple(int(x or 0) for x in m.groups()) if m else (0, 0, 0)


def scan_xcode(env, opts, out):
    dev = H("Library", "Developer")
    xcode_running = env.is_running(bid="com.apple.dt.Xcode")
    simple = [
        (("Xcode", "DerivedData"), "Xcode DerivedData", "Build intermediates and indexes of every project Xcode built.",
         "Rebuilt on the next build (the first build is slower)."),
        (("Xcode", "Products"), "Xcode Products", "Built products Xcode keeps for previews and testing.", "Rebuilt on the next build."),
        (("Xcode", "UserData", "Previews"), "SwiftUI preview simulators", "Simulator data used by SwiftUI previews.", "Recreated by Xcode."),
        (("CoreSimulator", "Caches"), "Simulator caches", "Caches of the iOS Simulator.", "Recreated by the Simulator."),
        (("XCPGDevices",), "Playground simulators", "Simulator devices used by Swift Playgrounds.", "Recreated by Xcode."),
    ]
    for rel, title, reason, restore in simple:
        p = os.path.join(dev, *rel)
        if isdir(p):
            c = Cand("xcode", title, [p], where=short(os.path.dirname(p)), reason=reason, restore=restore)
            if xcode_running and rel[-1] in ("DerivedData", "Products", "Previews"):
                c.block, c.tag, c.warn = True, "running", "Xcode is running. Quit it first, then clean."
            out.add(c)
    for plat in ("iOS", "watchOS", "tvOS", "visionOS", "macOS"):
        base = os.path.join(dev, "Xcode", "%s DeviceSupport" % plat)
        vers = sorted([n for n in listdir(base) if isdir(os.path.join(base, n))], key=version_key)
        for i, n in enumerate(vers):
            newest = i == len(vers) - 1
            out.add(Cand("xcode", "%s device support %s" % (plat, n), [os.path.join(base, n)], where=short(base),
                         reason="Debug symbols Xcode copied from a device running %s %s." % (plat, n),
                         restore="Copied again (takes a few minutes) the next time you connect such a device.",
                         block=newest, tag="newest" if newest else ""))
    arch = os.path.join(dev, "Xcode", "Archives")
    if isdir(arch) and listdir(arch):
        out.add(Cand("xcode", "Xcode archives", [arch], where=short(os.path.dirname(arch)), tier="review", action="trash",
                     reason="Archived app builds. Needed to symbolicate crash reports from those releases.",
                     restore="Put Back from the Trash. They can't be rebuilt exactly."))
    if not env.xcode or FAKE_HOME:
        return
    rc, js, _ = run(["/usr/bin/xcrun", "simctl", "list", "devices", "unavailable", "-j"], timeout=60)
    if rc == 0:
        try:
            devs = [d for lst in json.loads(js).get("devices", {}).values() for d in lst]
            dirs = [os.path.dirname(d["dataPath"]) for d in devs if d.get("dataPath")]
            if dirs:
                out.add(Cand("xcode", "Unavailable simulators (%d)" % len(dirs), [], where="xcrun simctl",
                             action="command", command=["/usr/bin/xcrun", "simctl", "delete", "unavailable"],
                             size=du_bytes(dirs),
                             reason="Simulators for iOS versions no installed Xcode supports anymore.",
                             restore="Create new simulators in Xcode if you need them."))
        except (ValueError, KeyError, TypeError):
            pass
    rc, js, _ = run(["/usr/bin/xcrun", "simctl", "runtime", "list", "-j"], timeout=60)
    if rc == 0:
        try:
            rts = list(json.loads(js).values())
            newest = {}
            for r in rts:
                plat = r.get("platformIdentifier", "")
                if plat not in newest or version_key(r.get("version", "")) > version_key(newest[plat].get("version", "")):
                    newest[plat] = r
            for r in rts:
                if r is newest.get(r.get("platformIdentifier", "")) or not r.get("deletable", True):
                    continue
                name = r.get("runtimeIdentifier", "").rsplit(".", 1)[-1].replace("-", " ", 1).replace("-", ".")
                out.add(Cand("xcode", "Simulator runtime %s" % (name or r.get("version")), [], where="xcrun simctl",
                             tier="review", action="command",
                             command=["/usr/bin/xcrun", "simctl", "runtime", "delete", r["identifier"]],
                             size=int(r.get("sizeBytes") or 0),
                             reason="An older simulator runtime. A newer one for the same platform is installed.",
                             restore="Download it again in Xcode › Settings › Components."))
        except (ValueError, KeyError, TypeError):
            pass


def brew_env():
    e = dict(os.environ)
    e.update(HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_ENV_HINTS="1", HOMEBREW_NO_ANALYTICS="1", HOMEBREW_NO_COLOR="1")
    return e


def scan_brew(env, opts, out):
    if FAKE_HOME:
        return
    brew = shutil.which("brew") or next((b for b in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew") if os.path.exists(b)), None)
    if not brew:
        return
    rc, so, se = run([brew, "cleanup", "--dry-run", "--scrub", "--prune=all"], timeout=180, env=brew_env())
    m = re.search(r"free approximately ([\d.,]+)\s*([KMGT]?B)", so + se)
    if not m:
        return
    size = int(float(m.group(1).replace(",", "")) * {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[m.group(2)])
    out.add(Cand(DEV, "Homebrew: old versions & downloads", [], where="brew cleanup", action="command",
                 command=[brew, "cleanup", "--scrub", "--prune=all"], size=size,
                 reason="Outdated package versions and cached downloads. Your current packages are untouched.",
                 restore="brew downloads them again if you ever reinstall."))


def docker_size(s):
    m = re.match(r"([\d.]+)\s*([kKMGT]?B)", s or "")
    if not m:
        return 0
    return int(float(m.group(1)) * {"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[m.group(2)])


def scan_docker(env, opts, out):
    if FAKE_HOME:
        return
    docker = shutil.which("docker") or next((d for d in (H(".docker", "bin", "docker"), H(".orbstack", "bin", "docker"),
                                                         "/usr/local/bin/docker", "/opt/homebrew/bin/docker",
                                                         "/Applications/Docker.app/Contents/Resources/bin/docker")
                                             if os.path.exists(d)), None)
    if not docker:
        return
    rc, so, _ = run([docker, "system", "df", "--format", "{{json .}}"], timeout=20)
    if rc != 0:
        return
    for line in so.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        kind, size = row.get("Type", ""), docker_size(row.get("Reclaimable", ""))
        if size <= 0:
            continue
        if kind == "Build Cache":
            out.add(Cand(DEV, "Docker build cache", [], where="docker", action="command",
                         command=[docker, "builder", "prune", "-af"], size=size,
                         reason="Layers cached by docker build.", restore="Rebuilt by the next docker build."))
        elif kind == "Images":
            out.add(Cand(DEV, "Docker images not used by any container", [], where="docker", tier="review",
                         action="command", command=[docker, "image", "prune", "-af"], size=size,
                         reason="Images no container uses.", restore="docker pull (or rebuild) them again."))
        elif kind == "Containers":
            out.add(Cand(DEV, "Stopped Docker containers", [], where="docker", tier="review", action="command",
                         command=[docker, "container", "prune", "-f"], size=size,
                         reason="Containers that aren't running. Files written inside them are lost.",
                         restore="Not recoverable; recreate them from their images."))


# ────────────────────────── downloads / apps / vms ───────────────────

INSTALLER_EXT = (".dmg", ".pkg", ".mpkg", ".iso", ".xip", ".exe", ".msi", ".msix", ".apk", ".aab",
                 ".appimage", ".deb", ".rpm")
ARCHIVE_EXT = (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tgz", ".txz", ".tbz2", ".zip", ".tar",
               ".7z", ".rar")
DUP_RE = re.compile(r"^(?P<base>.+?)(?: \(\d+\)| copy(?: \d+)?| \d)(?P<ext>\.[A-Za-z0-9]{1,8})?$")


def archive_stem(name):
    low = name.lower()
    for ext in ARCHIVE_EXT:
        if low.endswith(ext):
            return name[:-len(ext)]
    return None


def same_file(a, b, size):
    def digest(p):
        h = hashlib.sha1()
        with open(p, "rb") as f:
            if size > 512 * 1024 * 1024:
                h.update(f.read(8 << 20))
                f.seek(-(8 << 20), 2)
                h.update(f.read())
            else:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        return h.digest()
    try:
        return digest(a) == digest(b)
    except OSError:
        return False


def installed_match(env, filename):
    """Name of an installed app this installer/download is for, or None."""
    toks = re.findall(r"[a-z]+|\d+", filename.lower().rsplit(".", 1)[0])
    joined = set()
    for i in range(len(toks)):
        for j in range(i + 1, min(len(toks), i + 4) + 1):
            joined.add("".join(toks[i:j]))
    best = None
    for nm, bid in env.app_names.items():
        if len(nm) >= 3 and nm in joined and not bid.startswith("com.apple."):
            if best is None or len(nm) > len(best[0]):
                best = (nm, bid)
    return env.apps[best[1]]["name"] if best else None


def scan_downloads(env, opts, out):
    for folder in (H("Downloads"), H("Desktop")):
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            continue
        names = {e.name for e in entries}
        is_dl = folder == H("Downloads")
        where = short(folder)

        def add(title, p, tier, reason, restore="Put Back from the Trash.", size=-1, age=None, min_size=None):
            out.add(Cand("downloads", title, [p], where=where, tier=tier, action="trash", reason=reason,
                         restore=restore, size=size, age=age, age_label="untouched", min_size=min_size))

        for e in entries:
            n, p, low = e.name, e.path, e.name.lower()
            try:
                if e.is_symlink():
                    continue
                st = e.stat(follow_symlinks=False)
                if e.is_dir():
                    if low.endswith(".app"):
                        info = read_plist(os.path.join(p, "Contents", "Info.plist"))
                        bid = info.get("CFBundleIdentifier")
                        if env.is_running(path=p):
                            continue
                        other = env.apps.get(bid) if bid else None
                        if other and other["path"] != p:
                            add(n, p, "safe", "A copy of %s, which is already installed in %s." %
                                (other["name"], short(os.path.dirname(other["path"]))))
                        else:
                            add(n, p, "review", "An app sitting in %s that was never moved to Applications." % where)
                        continue
                    inner = []
                    for n2 in listdir(p):
                        p2 = os.path.join(p, n2)
                        if os.path.isfile(p2) and not os.path.islink(p2) and n2.lower().endswith(INSTALLER_EXT + (".ipsw",)):
                            inner.append((n2, p2))
                    for n2, p2 in inner:
                        firm = n2.lower().endswith(".ipsw")
                        add(n2, p2, "safe" if firm else "review",
                            "Apple device firmware. Finder downloads it again whenever a restore needs it." if firm
                            else "An installer inside a downloaded folder.", min_size=10 ** 7)
                    if is_dl and not inner and not os.path.exists(os.path.join(p, ".git")):
                        days = (NOW - newest_in(p)) / DAY
                        if days >= 30:
                            add(n + "/", p, "review", "A folder in Downloads nobody touched in %s." % ago(days),
                                age=days, min_size=opts.big_download)
                    continue
                if not e.is_file():
                    continue
                size = st.st_blocks * 512
                days = (NOW - max(st.st_mtime, st.st_atime)) / DAY
                if low.endswith(".ipsw"):
                    add(n, p, "safe", "Apple device firmware. Finder downloads it again whenever a restore needs it.",
                        size=size, age=days)
                elif low.endswith(INSTALLER_EXT):
                    app = installed_match(env, n)
                    if app:
                        add(n, p, "safe", "Installer for %s, which is already installed." % app, size=size, age=days,
                            restore="Put Back from the Trash, or download it again.", min_size=2 * 10 ** 7)
                    else:
                        add(n, p, "review", "An installer or disk image. Once the app is installed it isn't needed.",
                            size=size, age=days, restore="Put Back from the Trash, or download it again.",
                            min_size=2 * 10 ** 7)
                elif archive_stem(n) and isdir(os.path.join(folder, archive_stem(n))):
                    add(n, p, "safe", "Already extracted: the folder \"%s\" sits right next to it." % archive_stem(n),
                        size=size, age=days, min_size=2 * 10 ** 7)
                else:
                    m = DUP_RE.match(n)
                    orig = (m.group("base") + (m.group("ext") or "")) if m else None
                    if orig and orig in names and orig != n:
                        op = os.path.join(folder, orig)
                        try:
                            ost = os.stat(op, follow_symlinks=False)
                        except OSError:
                            ost = None
                        if ost and ost.st_size == st.st_size and st.st_size > 0 and same_file(p, op, st.st_size):
                            add(n, p, "safe", "Byte-for-byte identical copy of \"%s\"." % orig, size=size, age=days,
                                min_size=2 * 10 ** 7)
                            continue
                    if is_dl and days >= 30:
                        add(n, p, "review", "A download nobody opened or changed in %s." % ago(days), size=size,
                            age=days, min_size=opts.big_download)
            except OSError:
                continue


def app_last_used(path, info):
    best = 0.0
    exe = info.get("CFBundleExecutable")
    if exe:
        try:
            best = os.stat(os.path.join(path, "Contents", "MacOS", str(exe))).st_atime
        except OSError:
            pass
    bid = info.get("CFBundleIdentifier")
    if bid:
        best = max(best, mtime(H("Library", "Preferences", "%s.plist" % bid)))
    rc, so, _ = run(["/usr/bin/mdls", "-raw", "-name", "kMDItemLastUsedDate", path], timeout=15)
    try:
        best = max(best, datetime.strptime(so.strip(), "%Y-%m-%d %H:%M:%S %z").timestamp())
    except ValueError:
        pass
    return best or None


def find_apps(root, depth=3):
    found, level = [], [root]
    for _ in range(depth):
        nxt = []
        for d in level:
            for n in listdir(d):
                p = os.path.join(d, n)
                if not isdir(p):
                    continue
                if n.endswith(".app"):
                    found.append(p)
                else:
                    nxt.append(p)
        level = nxt[:200]
    return found


def scan_apps(env, opts, out):
    if FAKE_HOME:
        return
    targets = []
    for root in ("/Applications", H("Applications")):
        for n in listdir(root):
            p = os.path.join(root, n)
            if not isdir(p):
                continue
            if n.endswith(".app"):
                targets.append((p, n[:-4], [p]))
            elif n != "Utilities" and not isdir(os.path.join(p, "Hub", "Editor")):
                inner = find_apps(p)
                if inner:
                    targets.append((p, n, inner))

    def check(t):
        p, disp, apps = t
        infos = [read_plist(os.path.join(a, "Contents", "Info.plist")) for a in apps]
        ids = [str(i.get("CFBundleIdentifier", "")) for i in infos]
        if any(i.startswith("com.apple.") for i in ids):
            return None
        if any(env.is_running(bid=i) for i in ids if i) or any(env.is_running(path=a) for a in apps):
            return None
        times = [app_last_used(a, i) for a, i in zip(apps, infos)]
        times = [x for x in times if x]
        if not times:
            return None
        days = (NOW - max(times)) / DAY
        if days < opts.app_days:
            return None
        warn = []
        if any("adobe" in i.lower() for i in ids):
            warn.append("Adobe apps should be removed with the Creative Cloud uninstaller so their helpers go too.")
        try:
            if os.stat(p).st_uid == 0:
                warn.append("Installed for all users: macOS may ask for your password.")
        except OSError:
            pass
        return Cand("apps", disp, [p], where=short(os.path.dirname(p)), tier="review", action="trash",
                    reason="Not opened in %s (judged from when macOS last read the app)." % ago(days),
                    restore="Put Back from the Trash, or reinstall it. Your documents and settings stay.",
                    age=days, age_label="opened", warn=" ".join(warn), min_size=opts.app_min)

    with ThreadPoolExecutor(8) as ex:
        for c in ex.map(check, targets):
            if c:
                out.add(c)

    ed = "/Applications/Unity/Hub/Editor"
    if isdir(ed):
        env.projects_done.wait(900)
        for v in listdir(ed):
            p, app = os.path.join(ed, v), os.path.join(ed, v, "Unity.app")
            if not isdir(app) or env.is_running(path=app):
                continue
            days = (NOW - (app_last_used(app, read_plist(os.path.join(app, "Contents", "Info.plist"))) or NOW)) / DAY
            user = env.unity_used.get(v)
            if user and days < opts.app_days:
                continue
            c = Cand("apps", "Unity %s" % v, [p], where=short(ed), tier="review", action="trash", age=days,
                     age_label="opened", restore="Reinstall it from Unity Hub.", min_size=opts.app_min,
                     reason=("No Unity project found on this Mac uses this editor version." if not user else
                             "Not opened in %s." % ago(days)))
            if user:
                c.block, c.tag = True, "used"
                c.warn = "The project %s uses this version." % short(user)
            out.add(c)


def scan_vms(env, opts, out):
    spots = [(H("VirtualBox VMs"), None, "VirtualBox VM"), (H("Parallels"), ".pvm", "Parallels VM"),
             (H("Documents", "Parallels"), ".pvm", "Parallels VM"),
             (H("Virtual Machines.localized"), ".vmwarevm", "VMware VM"),
             (H("Documents", "Virtual Machines.localized"), ".vmwarevm", "VMware VM"),
             (H(".android", "avd"), ".avd", "Android emulator")]
    for base, ext, kind in spots:
        for n in listdir(base):
            p = os.path.join(base, n)
            if not isdir(p) or (ext and not n.endswith(ext)):
                continue
            days = (NOW - newest_in(p, 2000, 2)) / DAY
            paths = [p]
            if ext == ".avd" and os.path.isfile(p[:-4] + ".ini"):
                paths.append(p[:-4] + ".ini")
            c = Cand("vms", n[:-len(ext)] if ext else n, paths, where=short(base), tier="review", action="trash",
                     reason="%s, last changed %s ago. Deleting it deletes everything inside it." % (kind, ago(days)),
                     restore="Put Back from the Trash.", age=days, age_label="used")
            use = env.in_use(p)
            if use:
                c.block, c.tag, c.warn = True, "running", "This VM is %s." % use
            out.add(c)


def scan_info(env, opts, out):
    base = H("Library", "Application Support")
    for n in listdir(base):
        p = os.path.join(base, n)
        if isdir(p) and not n.startswith(APPLE_PREFIXES) and n not in APP_SUPPORT_SKIP:
            out.add(Cand("info", n, [p], where=short(base), tier="info", action="none",
                         reason="App data. sweep won't touch it: clean it up from inside the app, or uninstall the app.",
                         restore=""))
    try:
        trash = [os.path.join(H(".Trash"), n) for n in os.listdir(H(".Trash"))]
        if trash:
            out.add(Cand("trash", "Empty the Trash", trash, where="~/.Trash", tier="review", action="empty_trash",
                         reason="Things you already deleted. Emptying the Trash is permanent.",
                         restore="None: emptied for good.", min_size=0))
    except OSError:
        pass


SCANNERS = [("projects", scan_projects), ("caches", scan_caches), ("xcode", scan_xcode), ("homebrew", scan_brew),
            ("docker", scan_docker), ("downloads", scan_downloads), ("apps", scan_apps), ("vms", scan_vms),
            ("logs", scan_logs), ("leftovers", scan_leftovers), ("info", scan_info)]


# ───────────────────────────── pipeline ─────────────────────────────

def dedupe(cands):
    """Never list the same bytes twice: drop paths inside another candidate's path."""
    owner = {}
    for c in cands:
        for p in c.paths:
            if p not in owner or owner[p].tier == "info":
                owner[p] = c
    keep = []
    for c in cands:
        if not c.paths:
            keep.append(c)
            continue
        paths = []
        for p in c.paths:
            if owner.get(p) is not c:
                continue
            q, covered = os.path.dirname(p), False
            while q not in ("/", ""):
                o = owner.get(q)
                if o is not None and o is not c and o.tier != "info":
                    covered = True
                    break
                q = os.path.dirname(q)
            if not covered:
                paths.append(p)
        if paths:
            c.paths = paths
            keep.append(c)
    return keep


def finalize(cands, opts, env=None):
    out, small = [], {}
    for c in cands:
        if c.tier == "info":
            if c.size >= 2 * 10 ** 9:
                out.append(c)
            continue
        if c.size <= 0 and c.action != "empty_trash":
            continue
        lim = c.min_size if c.min_size is not None else opts.min_size
        if c.size >= lim:
            out.append(c)
        elif (c.group in ("appcaches", "devcaches", "projects", "downloads") and c.tier == "safe" and not c.block
              and c.action == ("trash" if c.group == "downloads" else "delete")):
            small.setdefault(c.group, []).append(c)
    labels = {"appcaches": "Smaller app caches", "devcaches": "Smaller developer caches",
              "projects": "Smaller build folders in idle projects",
              "downloads": "Small installers & copies of installed apps"}
    for g, items in small.items():
        tot = sum(i.size for i in items)
        if len(items) > 1 and tot >= (opts.min_size if g != "downloads" else 10 ** 7):
            items.sort(key=lambda i: -i.size)
            checks = {}
            for i in items:
                checks.update(i.checks)
            out.append(Cand(g, "%s (%d)" % (labels[g], len(items)), [p for i in items for p in i.paths],
                            where="combined", size=tot, checks=checks, action=items[0].action,
                            chmod=any(i.chmod for i in items),
                            reason="Combined: " + ", ".join("%s (%s)" % (i.title, i.where) for i in items[:5]) +
                                   (" and %d more." % (len(items) - 5) if len(items) > 5 else "."),
                            restore="Put Back from the Trash." if g == "downloads" else "Each regenerates on its own."))
    for c in out:
        if env is not None and not c.block and c.action in ("delete", "trash") and len(c.paths) == 1:
            use = next((u for u in (env.in_use(p) for p in c.paths) if u), "")
            if use:
                c.block, c.tag = True, "in use"
                c.warn = "Something on this Mac is using it (%s). Deleting it could break that." % use
        c.default = c.tier == "safe" and not c.block and c.action != "none"
        c.selected = c.default
    out.sort(key=lambda c: (GROUP_ORDER[c.group], -c.size))
    return out


SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


class Progress:
    def __init__(self, enabled):
        self.enabled = enabled
        self.text = ""
        self.t0 = time.time()
        self._stop = threading.Event()
        self._th = None

    def start(self):
        if self.enabled:
            self._th = threading.Thread(target=self._loop, daemon=True)
            self._th.start()
        return self

    def _loop(self):
        i = 0
        while not self._stop.wait(0.1):
            i += 1
            line = "%s %s  %ds" % (SPIN[i % len(SPIN)], self.text, time.time() - self.t0)
            width = shutil.get_terminal_size((100, 20)).columns - 1
            sys.stderr.write("\r\033[K" + line[:width])
            sys.stderr.flush()

    def stop(self):
        self._stop.set()
        if self._th:
            self._th.join()
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()


def scan(opts, show_progress=False, prog=None):
    env = Env().load()
    col = Collector()
    only = set(x.strip() for x in opts.only.split(",")) if opts.only else None
    chosen = [(n, f) for n, f in SCANNERS if only is None or n in only]
    if not any(n == "projects" for n, _ in chosen):
        env.projects_done.set()
    prog = prog or Progress(show_progress)
    prog.start()

    def guarded(name, fn):
        col.status[name] = "…"
        try:
            fn(env, opts, col)
        except Exception as e:      # one broken scanner must not sink the scan
            col.errors.append("%s: %s" % (name, e))
        finally:
            col.status[name] = "done"

    with ThreadPoolExecutor(len(chosen) or 1) as ex:
        futs = [ex.submit(guarded, n, f) for n, f in chosen]
        while not all(f.done() for f in futs):
            busy = [n + (" (%s)" % col.status[n] if col.status.get(n) not in ("…", "done", None) else "")
                    for n, _ in chosen if col.status.get(n) != "done"]
            prog.text = "Scanning: " + ", ".join(busy)
            time.sleep(0.1)
    cands = dedupe(col.items)
    for c in cands:
        if len(c.paths) > 1 and c.action in ("delete", "trash") and len(c.paths) <= 500:
            c.paths = [p for p in c.paths if not env.in_use(p)]
    cands = [c for c in cands if c.paths or c.action == "command"]
    todo = [c for c in cands if c.size < 0]
    done = [0]

    def measure(c):
        c.size = du_bytes(c.paths) if c.paths else 0
        done[0] += 1
        prog.text = "Measuring sizes: %d/%d" % (done[0], len(todo))

    with ThreadPoolExecutor(8) as ex:
        list(ex.map(measure, todo))
    prog.stop()
    return env, finalize(cands, opts, env), col.errors


# ───────────────────────────── cleaning ─────────────────────────────

KEEP = {HOME, H("Library"), H("Library", "Caches"), H("Library", "Application Support"), H("Library", "Developer"),
        H("Library", "Logs"), H("Documents"), H("Desktop"), H("Downloads"), H("Movies"), H("Music"), H("Pictures"),
        H("Public"), H("Applications"), H(".Trash"), H(".cache"), H(".config"), H(".local"), H(".cargo"), H(".npm"),
        H(".gradle"), H(".m2"), H("go"), "/Applications", "/Applications/Utilities", "/System", "/Library", "/Users", "/"}
NEVER_INSIDE = [H(".ssh"), H(".gnupg"), H("Library", "Keychains"), H("Library", "Mobile Documents"),
                H("Library", "CloudStorage"), H("Library", "Mail"), H("Library", "Messages"),
                H("Library", "Containers"), H("Library", "Group Containers"), H("Library", "Preferences"),
                H("Library", "Photos"), H("Library", "Calendars"), H("Library", "Application Support", "MobileSync"),
                H("Library", "Application Support", "AddressBook")]


def refuse(p, c):
    """Why `p` must not be removed (None = fine, 'gone' = already deleted). Checked right before deleting."""
    if not isinstance(p, str) or not os.path.isabs(p) or os.path.normpath(p) != p:
        return "not a clean absolute path"
    if not os.path.lexists(p):
        return "gone"
    if os.path.islink(p):
        return "is a symbolic link"
    if os.path.realpath(p) != p:
        return "goes through a symbolic link"
    in_home = p.startswith(HOME + "/")
    in_apps = p.startswith("/Applications/") and c.action == "trash" and c.group == "apps" and not FAKE_HOME
    if not (in_home or in_apps):
        return "outside your home folder"
    for k in KEEP:
        if p == k or k.startswith(p + "/"):
            return "protected folder"
    for n in NEVER_INSIDE:
        if p == n or p.startswith(n + "/"):
            return "inside protected personal data"
    if ".photoslibrary" in p.lower():
        return "inside a Photos library"
    trash = H(".Trash")
    if (p == trash or p.startswith(trash + "/")) != (c.action == "empty_trash"):
        return "Trash contents are only removed by emptying the Trash"
    if isdir(p) and os.path.lexists(os.path.join(p, ".git")):
        return "contains a git repository"
    marker = c.checks.get(p)
    if marker and not os.path.exists(marker):
        return "project changed since the scan (%s is gone)" % os.path.basename(marker)
    return None


def remove_path(p, chmod=False):
    if isdir(p):
        if chmod:
            run(["/bin/chmod", "-R", "u+w", p], timeout=600)
        run(["/bin/rm", "-rf", p], timeout=3600)
        if os.path.lexists(p) and not chmod:
            run(["/bin/chmod", "-R", "u+w", p], timeout=600)   # read-only trees (e.g. Go modules)
            run(["/bin/rm", "-rf", p], timeout=3600)
    else:
        try:
            os.unlink(p)
        except OSError:
            pass
    return not os.path.lexists(p)


FINDER_DELETE = ['-e', 'on run argv', '-e', 'tell application "Finder" to delete (POSIX file (item 1 of argv) as alias)',
                 '-e', 'end run']


def trash_paths(paths):
    """Move to the user's Trash (Put Back works). Returns the paths that are still there."""
    if not paths:
        return []
    if os.path.exists("/usr/bin/trash") and not FAKE_HOME:
        for i in range(0, len(paths), 100):
            run(["/usr/bin/trash"] + paths[i:i + 100], timeout=1800)
    left = [p for p in paths if os.path.lexists(p)]
    if FAKE_HOME:          # sandbox: emulate the Trash so tests never touch the real one
        os.makedirs(H(".Trash"), exist_ok=True)
        for p in left:
            dst = os.path.join(H(".Trash"), "%s-%d" % (os.path.basename(p), int(time.time() * 1e6)))
            os.rename(p, dst)
        return [p for p in paths if os.path.lexists(p)]
    for p in left:
        run(["/usr/bin/osascript"] + FINDER_DELETE + [p], timeout=300)
    return [p for p in paths if os.path.lexists(p)]


def empty_trash():
    t = H(".Trash")
    try:
        names = os.listdir(t)
    except PermissionError:
        rc, _, err = run(["/usr/bin/osascript", "-e", 'tell application "Finder" to empty trash'], timeout=1800)
        return rc == 0, err.strip()
    except OSError as e:
        return False, str(e)
    for n in names:
        remove_path(os.path.join(t, n))
    return True, ""


def log_history(c, ok, err, removed):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(HISTORY, "a") as f:
            f.write(json.dumps({"time": datetime.now().isoformat(timespec="seconds"), "title": c.title,
                                "group": c.group, "action": c.action, "size": c.size, "ok": ok, "error": err,
                                "paths": removed, "command": c.command}) + "\n")
    except OSError:
        pass


class Result:
    def __init__(self):
        self.freed = 0
        self.trashed = 0
        self.done = []
        self.failed = []   # (cand, message)


def clean(items, progress=None):
    res = Result()
    for i, c in enumerate(items):
        if progress:
            progress(i, len(items), c)
        err, removed, ok = "", [], False
        try:
            if c.action == "command":
                rc, so, se = run(c.command, timeout=3600, env=brew_env())
                ok = rc == 0
                if not ok:
                    err = ((se or so).strip().splitlines() or ["exit code %d" % rc])[-1]
                frac = 1.0 if ok else 0.0
            elif c.action in ("delete", "trash", "empty_trash"):
                good, problems = [], []
                for p in c.paths:
                    why = refuse(p, c)
                    if why == "gone":
                        continue
                    if why:
                        problems.append("%s: %s" % (short(p), why))
                    else:
                        good.append(p)
                if c.action == "trash":
                    fails = trash_paths(good)
                else:
                    fails = [p for p in good if not remove_path(p, c.chmod)]
                problems += ["%s: could not remove (permissions?)" % short(p) for p in fails]
                removed = [p for p in good if p not in fails]
                ok = not problems
                err = "; ".join(problems[:3]) + (" …" if len(problems) > 3 else "")
                frac = (len(removed) / float(len(good) + len(problems))) if (good or problems) else 1.0
            else:
                continue
        except Exception as e:     # keep going with the other items
            err, frac = str(e), 0.0
        if c.action == "trash":
            res.trashed += int(c.size * frac)
        else:
            res.freed += int(c.size * frac)
        if ok:
            res.done.append(c)
        else:
            res.failed.append((c, err))
            if frac > 0 and c.paths:      # partly cleaned: keep only what is left
                c.paths = [p for p in c.paths if os.path.lexists(p)]
                c.size = int(c.size * (1 - frac))
        log_history(c, ok, err, removed)
    return res


# ─────────────────────────────── output ──────────────────────────────

class Paint:
    def __init__(self, on):
        self.on = on

    def __call__(self, s, code):
        return "\033[%sm%s\033[0m" % (code, s) if self.on else s


def tag_for(c):
    if c.tag:
        return c.tag
    if c.age is not None and c.age_label:
        return "%s %s" % (c.age_label, ago(c.age))
    return ""


def print_report(cands, errors, color):
    P = Paint(color)
    du = shutil.disk_usage(HOME)
    print("%s  %s free of %s (%d%% used)" % (P("sweep", "1"), human(du.free), human(du.total),
                                              100 * (du.total - du.free) / du.total))
    for g, title, _ in GROUPS:
        items = [c for c in cands if c.group == g]
        if not items:
            continue
        print()
        print("%s  %s" % (P(title, "1"), P(human(sum(c.size for c in items)), "2")))
        for c in items:
            dot = {"safe": P("●", "32"), "review": P("●", "33"), "info": P("·", "34")}[c.tier]
            box = "   " if c.tier == "info" else ("[x]" if c.selected else "[ ]")
            print("  %s %s %8s  %s  %s  %s" % (box, dot, human(c.size), c.title, P(c.where, "2"),
                                               P(tag_for(c), "31" if c.warn else "2")))
    safe = sum(c.size for c in cands if c.tier == "safe")
    rev = sum(c.size for c in cands if c.tier == "review")
    sel = sum(c.size for c in cands if c.selected)
    print()
    print("%s %s safe · %s %s to review · %s pre-selected" % (P("●", "32"), human(safe), P("●", "33"), human(rev),
                                                              P(human(sel), "1;36")))
    print(P("Run `sweep` to pick and clean in a window, or `sweep clean` to remove the pre-selected items.", "2"))
    for e in errors:
        print(P("scanner error: " + e, "31"), file=sys.stderr)


def print_history(n=40):
    try:
        with open(HISTORY) as f:
            rows = [json.loads(x) for x in f if x.strip()]
    except (OSError, ValueError):
        print("Nothing cleaned yet.")
        return
    total = sum(r.get("size", 0) for r in rows if r.get("ok"))
    for r in rows[-n:]:
        print("%s  %-6s %8s  %-5s %s" % (r["time"].replace("T", " "), r["action"], human(r.get("size")),
                                         "ok" if r.get("ok") else "FAIL", r["title"]))
        if r.get("error"):
            print("      ", r["error"])
    print("\n%d actions logged, %s reclaimed in total. Log: %s" % (len(rows), human(total), short(HISTORY)))


# ──────────────────────────────── TUI ────────────────────────────────

def run_tui(cands, opts):
    if not os.environ.get("TERM") or os.environ.get("TERM") == "dumb":
        os.environ["TERM"] = "xterm-256color"
    import curses
    import locale
    locale.setlocale(locale.LC_ALL, "")
    if hasattr(curses, "set_escdelay"):
        try:
            curses.set_escdelay(25)
        except Exception:
            pass
    return curses.wrapper(lambda scr: Tui(scr, cands, opts).loop())


class Tui:
    DETAIL = 6

    def __init__(self, scr, cands, opts):
        import curses
        self.c = curses
        self.scr, self.cands, self.opts = scr, cands, opts
        counts = {}
        for x in cands:
            counts[x.group] = counts.get(x.group, 0) + 1
        self.folded = {"info"} | {g for g, n in counts.items() if n > 30}
        self.cur, self.top, self.flash = 0, 0, ""
        self.col = {}
        try:
            curses.start_color()
            curses.use_default_colors()
            for i, (k, fg) in enumerate((("safe", curses.COLOR_GREEN), ("review", curses.COLOR_YELLOW),
                                         ("acc", curses.COLOR_CYAN), ("warn", curses.COLOR_RED),
                                         ("info", curses.COLOR_BLUE)), 1):
                curses.init_pair(i, fg, -1)
                self.col[k] = curses.color_pair(i)
        except curses.error:
            pass
        for k in ("safe", "review", "acc", "warn", "info"):
            self.col.setdefault(k, 0)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        scr.keypad(True)

    # drawing primitives
    def put(self, y, x, s, attr=0, maxw=None):
        h, w = self.scr.getmaxyx()
        if y < 0 or y >= h or x >= w or x < 0:
            return x
        room = w - x - (1 if y == h - 1 else 0)
        if maxw is not None:
            room = min(room, maxw)
        if room <= 0:
            return x
        s = s[:room]
        try:
            self.scr.addstr(y, x, s, attr)
        except self.c.error:
            pass
        return x + len(s)

    def groups(self):
        res = []
        for g, title, _ in GROUPS:
            items = [x for x in self.cands if x.group == g]
            if items:
                res.append((g, title, items))
        return res

    def rows(self):
        rows = []
        for g, title, items in self.groups():
            rows.append(("g", g, title, items))
            if g not in self.folded:
                rows += [("c", x) for x in items]
        return rows

    def draw(self):
        c, scr = self.c, self.scr
        scr.erase()
        h, w = scr.getmaxyx()
        if h < 16 or w < 64:
            self.put(0, 0, "Make the terminal a bit bigger (64×16 or more), or press q.")
            scr.refresh()
            return
        du = shutil.disk_usage(HOME)
        sel = [x for x in self.cands if x.selected]
        sel_b = sum(x.size for x in sel)
        x = self.put(0, 0, " sweep ", c.A_REVERSE | c.A_BOLD)
        x = self.put(0, x + 1, "%s free of %s" % (human(du.free), human(du.total)), c.A_BOLD)
        right = "selected %s · %d item%s" % (human(sel_b), len(sel), "" if len(sel) == 1 else "s")
        self.put(0, max(x + 2, w - len(right) - 1), right, self.col["acc"] | c.A_BOLD)
        used = du.total - du.free
        barw = max(10, min(46, w - 44))
        b = int(round(barw * sel_b / float(du.total)))
        if sel_b and b == 0:
            b = 1
        a = max(0, min(barw - b, int(round(barw * (used - sel_b) / float(du.total)))))
        x = self.put(1, 1, "█" * a, self.col["review"] if used > 0.85 * du.total else 0)
        x = self.put(1, x, "█" * b, self.col["acc"])
        x = self.put(1, x, "░" * (barw - a - b), c.A_DIM)
        txt = " %d%% used" % (100 * used / du.total)
        if sel_b:
            txt += " → %d%% after cleaning" % (100 * (used - sel_b) / du.total)
        self.put(1, x + 1, txt)
        safe = sum(i.size for i in self.cands if i.tier == "safe")
        rev = sum(i.size for i in self.cands if i.tier == "review")
        x = self.put(2, 1, "●", self.col["safe"])
        x = self.put(2, x + 1, "safe %s" % human(safe))
        x = self.put(2, x + 2, "●", self.col["review"])
        x = self.put(2, x + 1, "review %s" % human(rev))
        self.put(2, x + 3, "safe = rebuilds itself, deleted  ·  review = your call, goes to Trash", c.A_DIM)

        rows = self.rows()
        top_y, bottom = 4, h - self.DETAIL - 2
        list_h = bottom - top_y + 1
        self.cur = max(0, min(self.cur, len(rows) - 1))
        if self.cur < self.top:
            self.top = self.cur
        if self.cur >= self.top + list_h:
            self.top = self.cur - list_h + 1
        self.top = max(0, min(self.top, max(0, len(rows) - list_h)))
        for i in range(list_h):
            ri = self.top + i
            if ri >= len(rows):
                break
            self.draw_row(top_y + i, rows[ri], ri == self.cur, w)
        if len(rows) > list_h:
            pos = "%d–%d of %d" % (self.top + 1, min(len(rows), self.top + list_h), len(rows))
            self.put(3, w - len(pos) - 2, pos, c.A_DIM)
        if not rows:
            self.put(top_y + 1, 3, "Nothing left to clean. Nice.", c.A_BOLD)
        self.draw_detail(rows[self.cur] if rows else None, h - self.DETAIL - 1, w)
        keys = " ↑↓ move  space select  ⏎ fold  a recommended  n none  o Finder  d clean  ? help  q quit"
        self.put(h - 1, 0, keys.ljust(w), c.A_REVERSE)
        if self.flash:
            self.put(h - 1, max(0, w - len(self.flash) - 2), " %s " % self.flash, c.A_REVERSE | c.A_BOLD)
        scr.refresh()

    def draw_row(self, y, row, focus, w):
        c = self.c
        base = c.A_REVERSE if focus else 0
        self.put(y, 0, " " * w, base)
        if row[0] == "g":
            _, g, title, items = row
            tot = sum(i.size for i in items)
            s = sum(i.size for i in items if i.selected)
            x = self.put(y, 1, "%s %s" % ("▸" if g in self.folded else "▾", title), base | c.A_BOLD)
            self.put(y, x + 1, "(%d)" % len(items), base | c.A_DIM)
            right = human(tot) if (g == "info" or not s) else "%s of %s" % (human(s), human(tot))
            self.put(y, w - len(right) - 2, right, base | c.A_BOLD | (self.col["acc"] if s else 0))
            return
        it = row[1]
        box = "   " if it.tier == "info" else ("[x]" if it.selected else "[ ]")
        x = self.put(y, 3, box, base | ((self.col["acc"] | c.A_BOLD) if it.selected else 0))
        x = self.put(y, x + 1, "·" if it.tier == "info" else "●", base | self.col[it.tier if it.tier != "info" else "info"])
        x = self.put(y, x + 1, human(it.size).rjust(8), base | c.A_BOLD)
        tag = tag_for(it)
        tag_w = len(tag) + 3 if tag else 1
        x = self.put(y, x + 2, it.title, base, maxw=max(0, w - x - 2 - tag_w))
        room = w - x - 2 - tag_w
        if it.where and room > 6:
            self.put(y, x + 2, ellipsize_left(it.where, room), base | c.A_DIM)
        if tag:
            self.put(y, w - len(tag) - 2, tag, base | (self.col["warn"] if it.warn and it.block else c.A_DIM))

    def draw_detail(self, row, y, w):
        c = self.c
        self.put(y, 0, "─" * w, c.A_DIM)
        if not row:
            return
        lines = []
        if row[0] == "g":
            g = row[1]
            lines.append((GROUP_TITLE[g], c.A_BOLD))
            lines += [(t, 0) for t in textwrap.wrap(GROUP_HELP[g], w - 4)[:2]]
            if g != "info":
                lines.append(("space selects or clears the whole group · ⏎ folds it", c.A_DIM))
        else:
            it = row[1]
            what = {"delete": "deleted permanently (it rebuilds itself)", "trash": "moved to the Trash (recoverable)",
                    "command": "cleaned with: %s" % " ".join(os.path.basename(a) if i == 0 else a
                                                             for i, a in enumerate(it.command or [])),
                    "empty_trash": "emptied permanently", "none": "not touched by sweep"}[it.action]
            label = {"safe": "SAFE", "review": "REVIEW", "info": "INFO"}[it.tier]
            x = self.put(y + 1, 2, label, self.col[it.tier] | c.A_BOLD)
            self.put(y + 1, x + 1, "· " + what, c.A_DIM)
            loc = short(it.paths[0]) if it.paths else (it.where or "")
            if len(it.paths) > 1:
                loc = "%s  (+%d more)" % (loc, len(it.paths) - 1)
            lines.append((loc, 0))
            lines += [(t, 0) for t in textwrap.wrap(it.reason, w - 4)[:2]]
            if it.restore:
                lines.append(("Get it back: " + it.restore, c.A_DIM))
            if it.warn:
                lines.append(("⚠ " + it.warn, self.col["warn"]))
            lines = [(ellipsize_left(lines[0][0], w - 4), 0)] + lines[1:]
            for i, (t, a) in enumerate(lines[:self.DETAIL - 1]):
                self.put(y + 2 + i, 2, t, a, maxw=w - 4)
            return
        for i, (t, a) in enumerate(lines[:self.DETAIL]):
            self.put(y + 1 + i, 2, t, a, maxw=w - 4)

    def modal(self, lines, title):
        c = self.c
        h, w = self.scr.getmaxyx()
        bw = min(w - 2, max([len(t) for t, _ in lines] + [len(title) + 4]) + 6)
        bh = min(h - 2, len(lines) + 4)
        win = c.newwin(bh, bw, max(0, (h - bh) // 2), max(0, (w - bw) // 2))
        win.erase()
        win.box()
        try:
            win.addstr(0, 2, " %s " % title, c.A_BOLD)
        except c.error:
            pass
        for i, (t, a) in enumerate(lines[:bh - 4]):
            try:
                win.addstr(2 + i, 3, t[:bw - 6], a)
            except c.error:
                pass
        win.refresh()
        return win

    def toggle_group(self, items):
        sel = [i for i in items if i.tier != "info"]
        on = not all(i.selected for i in sel)
        for i in sel:
            i.selected = on

    def help(self):
        c = self.c
        lines = [("↑ ↓ / j k     move           PgUp PgDn  page", 0),
                 ("space         select item, or the whole group on a group row", 0),
                 ("⏎ / ← →       fold or unfold a group", 0),
                 ("a             back to the recommended selection (all SAFE items)", 0),
                 ("n             select nothing", 0),
                 ("o             show the item in Finder", 0),
                 ("d             clean the selection (asks first)", 0),
                 ("q             quit without changing anything", 0),
                 ("", 0),
                 ("● SAFE    caches and build outputs that rebuild themselves. Deleted.", self.col["safe"]),
                 ("● REVIEW  personal or costly-to-restore things. Moved to the Trash.", self.col["review"]),
                 ("Nothing is pre-selected if it's running, in use, or in a project you touched recently.", c.A_DIM),
                 ("Every removal is logged: sweep history", c.A_DIM)]
        self.modal(lines, "sweep help")
        self.scr.getch()

    def clean_flow(self):
        c = self.c
        sel = [i for i in self.cands if i.selected and i.tier != "info"]
        if not sel:
            self.flash = "nothing selected"
            return
        dele = [i for i in sel if i.action == "delete"]
        tr = [i for i in sel if i.action == "trash"]
        cmd = [i for i in sel if i.action == "command"]
        et = [i for i in sel if i.action == "empty_trash"]
        lines = []
        if dele:
            lines.append(("Delete permanently %9s   %d item%s that rebuild themselves" %
                          (human(sum(i.size for i in dele)), len(dele), "" if len(dele) == 1 else "s"), 0))
        if tr:
            lines.append(("Move to Trash      %9s   %d item%s, recoverable" %
                          (human(sum(i.size for i in tr)), len(tr), "" if len(tr) == 1 else "s"), 0))
        for i in cmd:
            lines.append(("Run cleanup        %9s   %s" % (human(i.size), i.title), 0))
        if et:
            lines.append(("Empty the Trash    %9s   permanent" % human(sum(i.size for i in et)), self.col["warn"]))
        lines += [("", 0), ("Press y to clean, any other key to cancel.", c.A_BOLD)]
        self.modal(lines, "Clean %s?" % human(sum(i.size for i in sel)))
        if self.scr.getch() not in (ord("y"), ord("Y")):
            self.flash = "cancelled"
            return

        def prog(i, n, it):
            loc = short(it.paths[0]) if it.paths else " ".join(it.command or [])
            self.modal([("%d / %d   %s" % (i + 1, n, it.title), c.A_BOLD), (ellipsize_left(loc, 70), c.A_DIM)],
                       "Cleaning…")
        res = clean(sel, prog)
        gone = set(id(i) for i in res.done)
        self.cands = [i for i in self.cands if id(i) not in gone]
        du = shutil.disk_usage(HOME)
        lines = [("Freed about %s · free space now %s" % (human(res.freed), human(du.free)), c.A_BOLD)]
        if res.trashed:
            lines.append(("Moved %s to the Trash: it frees space once the Trash is emptied." % human(res.trashed), 0))
        for it, err in res.failed[:6]:
            lines.append(("✗ %s: %s" % (it.title, err), self.col["warn"]))
        if len(res.failed) > 6:
            lines.append(("… %d more problems, see: sweep history" % (len(res.failed) - 6), self.col["warn"]))
        lines.append(("", 0))
        if res.trashed:
            lines.append(("t = empty the whole Trash now (permanent, includes what was already there)", c.A_BOLD))
            lines.append(("any other key = keep the Trash as is", c.A_DIM))
        else:
            lines.append(("Press any key.", c.A_DIM))
        self.modal(lines, "Done")
        k = self.scr.getch()
        if res.trashed and k in (ord("t"), ord("T")):
            self.modal([("Emptying the Trash…", 0)], "Trash")
            ok, err = empty_trash()
            self.flash = "Trash emptied" if ok else "couldn't empty the Trash: %s" % (err or "denied")[:40]

    def loop(self):
        c = self.c
        while True:
            self.draw()
            k = self.scr.getch()
            rows = self.rows()
            h, _ = self.scr.getmaxyx()
            page = max(1, h - self.DETAIL - 7)
            self.flash = ""
            row = rows[self.cur] if rows else None
            if k in (ord("q"), ord("Q"), 27):
                return
            elif k in (c.KEY_UP, ord("k")):
                self.cur -= 1
            elif k in (c.KEY_DOWN, ord("j")):
                self.cur += 1
            elif k == c.KEY_PPAGE:
                self.cur -= page
            elif k == c.KEY_NPAGE:
                self.cur += page
            elif k in (c.KEY_HOME, ord("g")):
                self.cur = 0
            elif k in (c.KEY_END, ord("G")):
                self.cur = len(rows) - 1
            elif k == ord(" ") and row:
                if row[0] == "g":
                    self.toggle_group(row[3])
                elif row[1].tier != "info":
                    row[1].selected = not row[1].selected
                    self.cur += 1
            elif k in (10, 13, c.KEY_ENTER, c.KEY_RIGHT, c.KEY_LEFT, ord("l"), ord("h")) and row:
                g = row[1] if row[0] == "g" else row[1].group
                if row[0] == "c" and k in (10, 13, c.KEY_ENTER) and row[1].tier != "info":
                    row[1].selected = not row[1].selected
                    continue
                if k in (c.KEY_RIGHT, ord("l")):
                    self.folded.discard(g)
                elif k in (c.KEY_LEFT, ord("h")):
                    self.folded.add(g)
                elif g in self.folded:
                    self.folded.discard(g)
                else:
                    self.folded.add(g)
                if row[0] == "c":
                    self.cur = next(i for i, r in enumerate(self.rows()) if r[0] == "g" and r[1] == g)
            elif k == ord("a"):
                for i in self.cands:
                    i.selected = i.default
                self.flash = "recommended selection"
            elif k == ord("n"):
                for i in self.cands:
                    i.selected = False
            elif k == ord("o") and row and row[0] == "c" and row[1].paths:
                subprocess.Popen(["/usr/bin/open", "-R", row[1].paths[0]], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
                self.flash = "shown in Finder"
            elif k in (ord("d"), ord("c")):
                self.clean_flow()
            elif k == ord("?"):
                self.help()


# ─────────────────────────────── web UI ──────────────────────────────
# A local page served on 127.0.0.1 only. Every API call needs the random token from the URL,
# the Host header must be the loopback address (blocks DNS rebinding), and the API only acts on
# ids from sweep's own scan, never on paths sent by the page.

def item_json(c):
    return {"id": c.id, "group": c.group, "title": c.title, "where": c.where,
            "paths": [short(p) for p in c.paths[:6]], "npaths": len(c.paths), "size": c.size, "tier": c.tier,
            "action": c.action, "command": " ".join(c.command) if c.command else "", "reason": c.reason,
            "restore": c.restore, "warn": c.warn, "tag": c.tag, "block": c.block, "default": c.default,
            "age": None if c.age is None else round(c.age, 1), "age_label": c.age_label}


class WebApp:
    IDLE_EXIT = 30 * 60        # stop after 30 min without the page (tab closed, laptop asleep)
    FIRST_LOAD = 10 * 60

    def __init__(self, opts):
        self.opts = opts
        self.token = secrets.token_urlsafe(24)
        self.lock = threading.Lock()
        self.phase = "starting"
        self.prog = Progress(False)
        self.cands, self.errors = [], []
        self.scan_id, self.version, self.result_id = 0, 0, 0
        self.t0 = time.time()
        self.cleaning = None
        self.result = None
        self.seen = None
        self.bye = None
        self.port = 0

    def touch(self):
        self.seen = time.time()
        self.bye = None

    def start_scan(self):
        with self.lock:
            if self.phase in ("scanning", "cleaning"):
                return False
            self.phase, self.prog, self.t0 = "scanning", Progress(False), time.time()
        threading.Thread(target=self._scan, daemon=True).start()
        return True

    def _scan(self):
        try:
            _, cands, errors = scan(self.opts, prog=self.prog)
        except Exception as e:
            cands, errors = [], ["scan failed: %s" % e]
        with self.lock:
            self.scan_id += 1
            for i, c in enumerate(cands):
                c.id = "%d-%d" % (self.scan_id, i)
            self.cands, self.errors = cands, errors
            self.version += 1
            self.phase = "ready"

    def start_clean(self, ids):
        with self.lock:
            if self.phase != "ready":
                return "busy"
            byid = {c.id: c for c in self.cands}
            items = [byid[i] for i in ids if isinstance(i, str) and i in byid and byid[i].tier != "info"]
            if not items:
                return "nothing selected"
            self.phase = "cleaning"
            self.cleaning = {"i": 0, "n": len(items), "title": ""}
        threading.Thread(target=self._clean, args=(items,), daemon=True).start()
        return None

    def _clean(self, items):
        free0 = shutil.disk_usage(HOME).free

        def prog(i, n, c):
            self.cleaning = {"i": i, "n": n, "title": c.title}
        try:
            res = clean(items, prog)
        except Exception as e:
            res = Result()
            res.failed.append((items[0], str(e)))
        time.sleep(0.5)            # let APFS catch up before reading free space
        free1 = shutil.disk_usage(HOME).free
        with self.lock:
            gone = set(id(c) for c in res.done)
            self.cands = [c for c in self.cands if id(c) not in gone]
            self.result_id += 1
            self.result = {"id": self.result_id, "freed": res.freed, "trashed": res.trashed,
                           "free_before": free0, "free_after": free1, "done": len(res.done),
                           "failed": [{"title": c.title, "error": e} for c, e in res.failed]}
            self.version += 1
            self.cleaning = None
            self.phase = "ready"

    def state(self):
        du = shutil.disk_usage(HOME)
        with self.lock:
            return {"phase": self.phase, "scan_id": self.scan_id, "version": self.version,
                    "progress": self.prog.text, "elapsed": int(time.time() - self.t0),
                    "disk": {"total": du.total, "free": du.free},
                    "groups": [{"key": g, "title": t, "help": h} for g, t, h in GROUPS],
                    "items": [item_json(c) for c in self.cands] if self.phase != "scanning" or self.cands else [],
                    "errors": self.errors, "cleaning": self.cleaning, "result": self.result,
                    "home": short(HOME), "version_str": VERSION}

    def reveal(self, cid):
        with self.lock:
            c = next((x for x in self.cands if x.id == cid), None)
        if c and c.paths and os.path.lexists(c.paths[0]):
            subprocess.Popen(["/usr/bin/open", "-R", c.paths[0]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        return False

    def watchdog(self, srv):
        while True:
            time.sleep(2)
            now = time.time()
            if self.phase == "cleaning":
                continue
            if self.bye and now - self.bye > 6:             # tab closed and not reloaded
                break
            if self.seen is None and now - self.t0 > self.FIRST_LOAD:
                break
            if self.seen is not None and now - self.seen > self.IDLE_EXIT:
                break
        srv.shutdown()


def make_handler(app):
    from http.server import BaseHTTPRequestHandler
    from urllib.parse import urlparse, parse_qs

    class Handler(BaseHTTPRequestHandler):
        server_version = "sweep"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", ctype="application/json", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj).encode())

        def _host_ok(self):
            return self.headers.get("Host", "") in ("127.0.0.1:%d" % app.port, "localhost:%d" % app.port)

        def _origin_ok(self):
            o = self.headers.get("Origin")
            return o is None or o in ("http://127.0.0.1:%d" % app.port, "http://localhost:%d" % app.port)

        def _token_ok(self, given):
            return isinstance(given, str) and hmac.compare_digest(given.encode(), app.token.encode())

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, b"forbidden", "text/plain")
            url = urlparse(self.path)
            if url.path == "/":
                if not self._token_ok(parse_qs(url.query).get("t", [""])[0]):
                    return self._send(403, b"This page only opens from the Sweep app or the sweep command.",
                                      "text/plain; charset=utf-8")
                app.touch()
                return self._send(200, WEB_HTML.encode(), "text/html; charset=utf-8", {
                    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; "
                                               "style-src 'unsafe-inline'; connect-src 'self'; img-src data:; "
                                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})
            if url.path == "/api/state":
                if not self._token_ok(self.headers.get("X-Sweep-Token", "")):
                    return self._json({"error": "bad token"}, 403)
                app.touch()
                return self._json(app.state())
            return self._send(404, b"not found", "text/plain")

        def do_POST(self):
            if not self._host_ok() or not self._origin_ok():
                return self._json({"error": "forbidden"}, 403)
            url = urlparse(self.path)
            if url.path == "/api/bye":           # sendBeacon from a closing tab: token in the query
                if self._token_ok(parse_qs(url.query).get("t", [""])[0]):
                    app.bye = time.time()
                return self._send(204)
            if not self._token_ok(self.headers.get("X-Sweep-Token", "")):
                return self._json({"error": "bad token"}, 403)
            if "application/json" not in self.headers.get("Content-Type", ""):
                return self._json({"error": "json only"}, 415)
            try:
                n = min(int(self.headers.get("Content-Length", "0")), 1 << 20)
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._json({"error": "bad json"}, 400)
            app.touch()
            if url.path == "/api/scan":
                return self._json({"ok": app.start_scan()})
            if url.path == "/api/clean":
                err = app.start_clean(body.get("ids") or [])
                return self._json({"ok": err is None, "error": err})
            if url.path == "/api/reveal":
                return self._json({"ok": app.reveal(body.get("id"))})
            if url.path == "/api/empty-trash":
                ok, err = empty_trash()
                return self._json({"ok": ok, "error": err})
            if url.path == "/api/quit":
                app.bye = time.time() - 10
                return self._json({"ok": True})
            return self._json({"error": "not found"}, 404)

    return Handler


def run_web(opts, open_browser=True):
    from http.server import ThreadingHTTPServer
    app = WebApp(opts)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    srv.daemon_threads = True
    app.port = srv.server_address[1]
    url = "http://127.0.0.1:%d/?t=%s" % (app.port, app.token)
    app.start_scan()
    threading.Thread(target=app.watchdog, args=(srv,), daemon=True).start()
    if open_browser:
        subprocess.Popen(["/usr/bin/open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if sys.stdout.isatty():
        print("Sweep is open in your browser. If it didn't open, visit:\n  %s\n"
              "Closing the tab stops it (or press Ctrl+C)." % url)
    else:
        print(url, flush=True)
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


WEB_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sweep</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0' stop-color='%23338ced'/%3E%3Cstop offset='1' stop-color='%2300b894'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='32' height='32' rx='8' fill='url(%23g)'/%3E%3Cpath d='M16 6l2.4 6.6L25 15l-6.6 2.4L16 24l-2.4-6.6L7 15l6.6-2.4z' fill='white'/%3E%3C/svg%3E">
<style>
:root{
  color-scheme:light;
  --page:#f4f4f6;--surface:#ffffff;--surface-2:#f7f7f9;--ink:#191919;--ink-2:#666666;--ink-3:#8a8a8a;
  --line:rgba(11,11,11,.10);--hair:#e7e7e7;
  --used:#257de0;--sel:#f47230;--track:#cce3fd;
  --good:#0aac23;--warning:#fbb315;--critical:#dc3c3d;
  --accent:#257de0;--accent-ink:#ffffff;
  --shadow:0 1px 2px rgba(0,0,0,.04),0 6px 20px rgba(0,0,0,.05);
}
@media (prefers-color-scheme:dark){:root{
  color-scheme:dark;
  --page:#0b0b0b;--surface:#191919;--surface-2:#212121;--ink:#efefef;--ink-2:#9c9c9c;--ink-3:#7d7d7d;
  --line:rgba(255,255,255,.10);--hair:#303030;
  --used:#338ced;--sel:#e76624;--track:#0e3d7e;--accent:#338ced;--shadow:none;
}}
*{box-sizing:border-box}
html,body{margin:0;background:var(--page);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1020px;margin:0 auto;padding:26px 24px 130px}
.top{display:flex;align-items:center;gap:10px;margin-bottom:16px}
.logo{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,#338ced,#00b894);display:grid;place-items:center}
.brand{font-weight:650;font-size:17px;letter-spacing:-.01em}
.grow{flex:1}
button{font:inherit;color:inherit;border:1px solid var(--line);background:var(--surface);border-radius:9px;padding:6px 12px;cursor:pointer}
button:hover:not(:disabled){background:var(--surface-2)}
button.primary{background:var(--accent);color:var(--accent-ink);border-color:transparent;font-weight:600;padding:9px 18px}
button.primary:hover:not(:disabled){background:var(--accent);filter:brightness(1.07)}
button.danger{color:var(--critical)}
button:disabled{opacity:.45;cursor:default}
button:focus-visible,input:focus-visible,.ghead:focus-visible,.row:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow)}
.disk{padding:22px 24px 20px}
.hero{font-size:52px;font-weight:650;letter-spacing:-.025em;line-height:1.05}
.hero span{font-size:18px;font-weight:500;color:var(--ink-2);letter-spacing:0;margin-left:8px}
.sub{color:var(--ink-2);margin-top:6px}
.sub b{color:var(--ink);font-weight:600}
.bar{display:flex;gap:2px;height:28px;margin:18px 0 10px}
.bar>div{height:100%;border-radius:4px;display:flex;align-items:center;padding:0 8px;font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;min-width:0;transition:flex-grow .4s ease}
.bar .used{background:var(--used);color:#fff}
.bar .sel{background:var(--sel);color:#fff}
.bar .free{background:var(--track);color:var(--ink)}
.legend{display:flex;gap:18px;flex-wrap:wrap;color:var(--ink-2);font-size:13px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:12px}
.tile{padding:14px 16px}
.tile .label{color:var(--ink-2);font-size:13px;display:flex;align-items:center;gap:7px}
.tile .value{font-size:26px;font-weight:620;margin-top:2px;letter-spacing:-.01em}
.tile .note{color:var(--ink-3);font-size:12px}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex:none}
.dot.safe{background:var(--good)}.dot.review{background:var(--warning)}.dot.info{background:var(--ink-3)}
.dot.sel{background:var(--sel)}
.toolbar{display:flex;gap:8px;align-items:center;margin:22px 0 8px;flex-wrap:wrap}
.search{flex:1;min-width:180px;max-width:320px;border:1px solid var(--line);background:var(--surface);border-radius:9px;padding:7px 11px;font:inherit;color:inherit}
.group{margin-top:12px;overflow:hidden}
.ghead{display:flex;align-items:center;gap:10px;padding:13px 16px;cursor:pointer;user-select:none}
.chev{color:var(--ink-3);width:12px;transition:transform .15s;flex:none}
.group.folded .chev{transform:rotate(-90deg)}
.gtitle{font-weight:620}
.gcount{color:var(--ink-3)}
.gsize{margin-left:auto;color:var(--ink-2);white-space:nowrap}
.gsize b{color:var(--ink);font-weight:620}
.showmore{display:block;width:100%;text-align:left;border:0;border-top:1px solid var(--hair);border-radius:0;background:transparent;color:var(--accent);padding:10px 16px 11px 60px;font-weight:500}
.ghelp{padding:0 16px 12px 60px;color:var(--ink-2);font-size:13px;margin-top:-8px}
.group.folded .ghelp,.group.folded .rows{display:none}
.rows{border-top:1px solid var(--hair)}
.row{display:grid;grid-template-columns:22px 68px 76px minmax(0,1fr) auto 12px;align-items:center;gap:10px;padding:9px 16px;cursor:pointer}
.row+.row,.detail+.row{border-top:1px solid var(--hair)}
.row:hover{background:var(--surface-2)}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--ink-2)}
.size{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
.name{min-width:0;display:flex;gap:8px;align-items:baseline;overflow:hidden}
.name .t{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:0 1 auto;min-width:0}
.name .w{color:var(--ink-3);font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1 1 0;min-width:0}
.tag{font-size:12px;color:var(--ink-2);background:var(--surface-2);border:1px solid var(--line);border-radius:20px;padding:1px 8px;white-space:nowrap}
.tag.warn{color:var(--ink)}
.tag.warn::before{content:"⚠︎ ";color:var(--warning)}
.more{color:var(--ink-3);transition:transform .15s;font-size:12px}
.row.open .more{transform:rotate(90deg)}
.detail{padding:10px 16px 14px 136px;background:var(--surface-2);border-top:1px solid var(--hair);font-size:13px;display:grid;gap:7px}
.detail .k{color:var(--ink-3);display:inline-block;width:96px;flex:none}
.detail .kv{display:flex;gap:6px;align-items:baseline}
.detail code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--surface);border:1px solid var(--line);padding:1px 6px;border-radius:5px;word-break:break-all}
.paths{display:flex;flex-direction:column;gap:3px;align-items:flex-start}
.warnbox{border-left:3px solid var(--warning);padding:7px 10px;background:var(--surface);border-radius:6px}
.detail .acts{display:flex;gap:8px;margin-top:2px}
input[type=checkbox]{width:16px;height:16px;accent-color:var(--accent);margin:0;cursor:pointer}
input[type=checkbox]:disabled{cursor:default;opacity:.3}
.foot{position:fixed;left:0;right:0;bottom:0;padding:14px 24px;background:color-mix(in srgb,var(--surface) 84%,transparent);backdrop-filter:saturate(1.4) blur(18px);-webkit-backdrop-filter:saturate(1.4) blur(18px);border-top:1px solid var(--line);z-index:5}
.foot .in{max-width:1020px;margin:0 auto;display:flex;align-items:center;gap:16px}
.foot .sum{font-weight:620;font-size:15px}
.foot .split{color:var(--ink-2);font-size:13px}
.scrim{position:fixed;inset:0;background:rgba(0,0,0,.38);display:grid;place-items:center;z-index:10}
.modal{width:min(540px,calc(100vw - 32px));padding:22px 24px;max-height:calc(100vh - 40px);overflow:auto}
.modal h2{margin:0 0 4px;font-size:19px;letter-spacing:-.01em}
.lines{margin:16px 0 4px;display:grid;gap:9px}
.line{display:flex;gap:10px;align-items:baseline}
.line .amt{margin-left:auto;font-variant-numeric:tabular-nums;font-weight:600;white-space:nowrap}
.line .what{color:var(--ink-2);font-size:13px}
.actions{display:flex;justify-content:flex-end;gap:8px;margin-top:20px}
.progress{height:8px;border-radius:8px;background:var(--track);overflow:hidden;margin:16px 0 8px}
.progress>div{height:100%;background:var(--used);border-radius:8px;transition:width .3s}
.big{font-size:42px;font-weight:650;letter-spacing:-.025em;margin:6px 0 2px}
.fails{margin-top:12px;display:grid;gap:6px;font-size:13px}
.fails div{border-left:3px solid var(--critical);padding:4px 10px;background:var(--surface-2);border-radius:6px;word-break:break-word}
.scanning{display:grid;place-items:center;text-align:center;gap:10px;padding:70px 20px}
.spinner{width:34px;height:34px;border-radius:50%;border:3px solid var(--track);border-top-color:var(--used);animation:spin .9s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){.spinner{animation-duration:3s}.bar>div,.progress>div{transition:none}}
.muted{color:var(--ink-2)}.faint{color:var(--ink-3);font-size:12.5px}
.toast{position:fixed;bottom:86px;left:50%;transform:translateX(-50%);background:var(--ink);color:var(--page);padding:8px 14px;border-radius:10px;font-size:13px;opacity:0;transition:opacity .2s;pointer-events:none;z-index:20}
.toast.show{opacity:1}
.empty{padding:44px 20px;text-align:center;color:var(--ink-2)}
.empty b{display:block;color:var(--ink);font-size:17px;margin-bottom:4px}
.errors{margin-top:12px;color:var(--ink-2);font-size:12.5px}
@media (max-width:760px){
  .tiles{grid-template-columns:1fr}
  .row{grid-template-columns:22px 70px minmax(0,1fr) 12px}
  .row .pill,.row .tag{display:none}
  .detail{padding-left:16px}
  .hero{font-size:40px}
}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div class="logo" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24"><path d="M12 2l2.6 7.4L22 12l-7.4 2.6L12 22l-2.6-7.4L2 12l7.4-2.6z" fill="#fff"/></svg></div>
    <div class="brand">Sweep</div>
    <div class="grow"></div>
    <button id="rescan" type="button">Scan again</button>
  </div>
  <section class="card disk" id="disk" aria-live="polite"></section>
  <div class="tiles" id="tiles"></div>
  <div class="toolbar" id="toolbar">
    <input class="search" id="q" type="search" placeholder="Filter by name or folder" aria-label="Filter items">
    <div class="grow"></div>
    <button id="recommended" type="button">Select recommended</button>
    <button id="none" type="button">Select none</button>
  </div>
  <main id="list"></main>
  <div class="errors" id="errors"></div>
</div>
<div class="foot"><div class="in">
  <div><div class="sum" id="sum">Nothing selected</div><div class="split" id="split">Pick what to clean, then press Clean.</div></div>
  <div class="grow"></div>
  <button class="primary" id="clean" type="button" disabled>Clean…</button>
</div></div>
<div id="modal"></div>
<div class="toast" id="toast" role="status"></div>
<script>
"use strict";
const T = new URLSearchParams(location.search).get("t") || "";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = (n) => { if (n == null || n < 0) return "?"; const u = ["B","KB","MB","GB","TB"]; let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return (i < 2 ? Math.round(n) : n < 100 ? n.toFixed(1) : Math.round(n)) + " " + u[i]; };
const ago = (d) => d == null ? "" : d < 1 ? "today" : d < 14 ? Math.floor(d) + "d" : d < 60 ? Math.floor(d / 7) + "w" : d < 365 ? Math.floor(d / 30) + "mo" : (d / 365).toFixed(1).replace(/\.0$/, "") + "y";
const shortPath = (p) => { if (!p || p.length <= 46) return p || ""; const parts = p.split("/"); return parts.length > 3 ? "…/" + parts.slice(-2).join("/") : p; };
const plural = (n, w) => n + " " + w + (n === 1 ? "" : "s");

async function api(path, body) {
  const r = await fetch(path, {method: body === undefined ? "GET" : "POST", cache: "no-store",
    headers: {"X-Sweep-Token": T, "Content-Type": "application/json"},
    body: body === undefined ? undefined : JSON.stringify(body)});
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

let S = null, scanId = -1, version = -1, sel = new Set(), openRows = new Set(), folded = new Set();
let query = "", modal = null, ackResult = 0, gone = false, showAll = new Set();
const TOP = 12;
const byId = () => new Map((S ? S.items : []).map((i) => [i.id, i]));

function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("show"); clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove("show"), 1800); }

async function tick() {
  try { S = await api("/api/state"); }
  catch (e) { if (!gone) { gone = true; showGone(); } return; }
  if (S.scan_id !== scanId && S.phase !== "scanning") {
    scanId = S.scan_id;
    sel = new Set(S.items.filter((i) => i.default).map((i) => i.id));
    openRows = new Set();
    const counts = {}; S.items.forEach((i) => counts[i.group] = (counts[i.group] || 0) + 1);
    folded = new Set(Object.keys(counts).filter((g) => g === "info"));
    showAll = new Set();
    version = -1;
  }
  if (S.version !== version || S.phase === "scanning") {
    version = S.version;
    const ids = new Set(S.items.map((i) => i.id));
    sel = new Set([...sel].filter((id) => ids.has(id)));
    renderList();
  }
  renderTop();
  renderModal();
  setTimeout(tick, S.phase === "ready" && !modal ? 2500 : 400);
}

function selection() {
  const m = byId(); const items = [...sel].map((id) => m.get(id)).filter(Boolean);
  const sum = (a) => a.reduce((s, i) => s + Math.max(0, i.size), 0);
  const del = items.filter((i) => i.action === "delete"), tr = items.filter((i) => i.action === "trash");
  const cmd = items.filter((i) => i.action === "command"), et = items.filter((i) => i.action === "empty_trash");
  return {items, total: sum(items), del, tr, cmd, et, sum};
}

function renderTop() {
  const d = S.disk, s = selection();
  const used = d.total - d.free, selB = Math.min(s.total, used);
  const pct = (x) => Math.round(100 * x / d.total);
  const parts = [["used", "Used, kept", used - selB], ["sel", "Selected to free", selB], ["free", "Free", d.free]];
  const share = (v) => (100 * v / d.total).toFixed(1) + "%";
  const bar = parts.filter((p) => p[2] > 0).map((p) => {
    const w = p[2] / d.total, label = w > 0.09 ? fmt(p[2]) : "";
    return `<div class="${p[0]}" style="flex:${w} 1 0" title="${esc(p[1])}: ${fmt(p[2])} (${share(p[2])})">${label}</div>`;
  }).join("");
  const legend = parts.map((p) => {
    const printed = p[2] / d.total > 0.09;
    const color = p[0] === "used" ? "var(--used)" : p[0] === "sel" ? "var(--sel)" : "var(--track)";
    return `<span><i style="background:${color}"></i>${esc(p[1])}${printed || p[2] <= 0 ? "" : " " + fmt(p[2])}</span>`;
  }).join("");
  const after = d.free + s.total;
  $("#disk").innerHTML = `
    <div class="hero">${fmt(d.free)}<span>free of ${fmt(d.total)}</span></div>
    <div class="sub">${pct(used)}% used${s.total > 0 ? ` · cleaning the selection brings you to <b>${fmt(after)} free</b>` : ""}${s.tr.length ? " (after emptying the Trash)" : ""}</div>
    <div class="bar" role="img" aria-label="Disk: ${fmt(used - selB)} used and kept, ${fmt(selB)} selected to free, ${fmt(d.free)} free, of ${fmt(d.total)}">${bar}</div>
    <div class="legend">${legend}</div>`;
  const items = S.items || [];
  const safe = items.filter((i) => i.tier === "safe"), rev = items.filter((i) => i.tier === "review");
  const tsum = (a) => a.reduce((x, i) => x + Math.max(0, i.size), 0);
  $("#tiles").innerHTML = `
    <div class="card tile"><div class="label"><span class="dot safe"></span>Safe to clean</div><div class="value">${S.phase === "scanning" && !items.length ? "…" : fmt(tsum(safe))}</div><div class="note">Rebuilds itself. Deleted for good.</div></div>
    <div class="card tile"><div class="label"><span class="dot review"></span>Worth a look</div><div class="value">${S.phase === "scanning" && !items.length ? "…" : fmt(tsum(rev))}</div><div class="note">Your call. Goes to the Trash.</div></div>
    <div class="card tile"><div class="label"><span class="dot sel"></span>Selected</div><div class="value">${fmt(s.total)}</div><div class="note">${plural(s.items.length, "item")}</div></div>`;
  const parts2 = [];
  if (s.del.length) parts2.push(fmt(s.sum(s.del)) + " deleted");
  if (s.tr.length) parts2.push(fmt(s.sum(s.tr)) + " to the Trash");
  if (s.cmd.length) parts2.push(fmt(s.sum(s.cmd)) + " by cleanup commands");
  if (s.et.length) parts2.push("Trash emptied");
  $("#sum").textContent = s.items.length ? `${fmt(s.total)} selected · ${plural(s.items.length, "item")}` : "Nothing selected";
  $("#split").textContent = s.items.length ? parts2.join(" · ") : (S.phase === "scanning" ? "Scanning… nothing is deleted until you confirm." : "Pick what to clean, then press Clean.");
  const btn = $("#clean");
  btn.disabled = !s.items.length || S.phase !== "ready";
  btn.textContent = s.items.length ? `Clean ${fmt(s.total)}…` : "Clean…";
  $("#rescan").disabled = S.phase !== "ready";
  $("#errors").textContent = (S.errors || []).length ? "Some checks were skipped: " + S.errors.join("; ") : "";
}

function matches(i) {
  if (!query) return true;
  const q = query.toLowerCase();
  return (i.title + " " + i.where + " " + i.paths.join(" ")).toLowerCase().includes(q);
}

function renderList() {
  const list = $("#list");
  if (S.phase === "scanning" && !S.items.length) {
    list.innerHTML = `<div class="card scanning"><div class="spinner" aria-hidden="true"></div>
      <div><b>Scanning your Mac…</b></div><div class="muted" id="prog"></div>
      <div class="faint">Read-only. Nothing is deleted until you pick items and confirm.</div></div>`;
    updateProgress();
    return;
  }
  const items = S.items.filter(matches);
  if (!items.length) {
    list.innerHTML = `<div class="card empty"><b>${S.items.length ? "No match" : "Nothing worth cleaning"}</b>${S.items.length ? "Try another filter." : "Your Mac is tidy. Scan again any time."}</div>`;
    return;
  }
  let html = "";
  for (const g of S.groups) {
    const gi = items.filter((i) => i.group === g.key);
    if (!gi.length) continue;
    const selectable = gi.filter((i) => i.tier !== "info");
    const nsel = selectable.filter((i) => sel.has(i.id)).length;
    const tot = gi.reduce((x, i) => x + Math.max(0, i.size), 0);
    const st = gi.filter((i) => sel.has(i.id)).reduce((x, i) => x + Math.max(0, i.size), 0);
    const isF = folded.has(g.key);
    html += `<section class="card group${isF ? " folded" : ""}" data-g="${g.key}">
      <div class="ghead" data-fold="${g.key}" tabindex="0" role="button" aria-expanded="${!isF}">
        <svg class="chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 4.5l3.5 3.5 3.5-3.5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
        ${selectable.length ? `<input type="checkbox" data-gsel="${g.key}" aria-label="Select all in ${esc(g.title)}" ${nsel && nsel === selectable.length ? "checked" : ""} data-ind="${nsel > 0 && nsel < selectable.length ? 1 : 0}">` : `<span style="width:16px"></span>`}
        <span class="gtitle">${esc(g.title)}</span><span class="gcount">${gi.length}</span>
        <span class="gsize">${g.key === "info" ? `<b>${fmt(tot)}</b>` : st ? `<b>${fmt(st)}</b> of ${fmt(tot)}` : `<b>${fmt(tot)}</b>`}</span>
      </div>
      <div class="ghelp">${esc(g.help)}</div>
      <div class="rows">${(showAll.has(g.key) || query ? gi : gi.slice(0, TOP)).map(row).join("")}${!showAll.has(g.key) && !query && gi.length > TOP ? `<button type="button" class="showmore" data-more="${g.key}">Show ${gi.length - TOP} more · ${fmt(gi.slice(TOP).reduce((x, i) => x + Math.max(0, i.size), 0))}</button>` : ""}</div>
    </section>`;
  }
  list.innerHTML = html;
  list.querySelectorAll("input[data-ind='1']").forEach((el) => el.indeterminate = true);
}

function row(i) {
  const open = openRows.has(i.id);
  const tag = i.tag || (i.age != null && i.age_label ? i.age_label + " " + ago(i.age) : "");
  const tierName = {safe: "Safe", review: "Review", info: "Info"}[i.tier];
  const what = {delete: "Deleted for good (it rebuilds itself)", trash: "Moved to the Trash (recoverable)",
    command: "Runs: " + i.command, empty_trash: "Trash emptied for good", none: "Not touched by Sweep"}[i.action];
  let html = `<div class="row${open ? " open" : ""}" data-row="${i.id}" tabindex="0" aria-expanded="${open}">
    ${i.tier === "info" ? "<span></span>" : `<input type="checkbox" data-sel="${i.id}" aria-label="Select ${esc(i.title)}" ${sel.has(i.id) ? "checked" : ""}>`}
    <span class="pill"><span class="dot ${i.tier}"></span>${tierName}</span>
    <span class="size">${fmt(i.size)}</span>
    <span class="name"><span class="t" title="${esc(i.title)}">${esc(i.title)}</span><span class="w" title="${esc(i.where)}">${esc(shortPath(i.where))}</span></span>
    ${tag ? `<span class="tag${i.block && i.warn ? " warn" : ""}">${esc(tag)}</span>` : "<span></span>"}
    <span class="more" aria-hidden="true">›</span>
  </div>`;
  if (open) {
    const paths = i.paths.map((p) => `<code>${esc(p)}</code>`).join("") + (i.npaths > i.paths.length ? `<span class="faint">and ${i.npaths - i.paths.length} more</span>` : "");
    html += `<div class="detail">
      ${i.paths.length ? `<div class="kv"><span class="k">${i.npaths > 1 ? "Locations" : "Location"}</span><span class="paths">${paths}</span></div>` : ""}
      <div class="kv"><span class="k">${i.tier === "safe" ? "Why it's safe" : "What it is"}</span><span>${esc(i.reason)}</span></div>
      ${i.restore ? `<div class="kv"><span class="k">Get it back</span><span>${esc(i.restore)}</span></div>` : ""}
      <div class="kv"><span class="k">When cleaned</span><span>${esc(what)}</span></div>
      ${i.warn ? `<div class="warnbox">⚠︎ ${esc(i.warn)}</div>` : ""}
      ${i.paths.length ? `<div class="acts"><button type="button" data-reveal="${i.id}">Show in Finder</button></div>` : ""}
    </div>`;
  }
  return html;
}

function updateProgress() {
  const p = $("#prog");
  if (p && S) p.textContent = (S.progress || "Starting…").replace(/^Scanning: /, "Looking at: ") + " · " + S.elapsed + "s";
}

function renderModal() {
  const box = $("#modal");
  if (S && S.phase === "scanning") updateProgress();
  if (S && S.phase === "cleaning" && S.cleaning) {
    const c = S.cleaning, pct = c.n ? Math.round(100 * c.i / c.n) : 0;
    modal = "cleaning";
    box.innerHTML = `<div class="scrim"><div class="card modal" role="dialog" aria-modal="true" aria-label="Cleaning">
      <h2>Cleaning…</h2><div class="muted">${c.i + 1} of ${c.n} · ${esc(c.title)}</div>
      <div class="progress"><div style="width:${pct}%"></div></div>
      <div class="faint">Keep this tab open until it finishes.</div></div></div>`;
    return;
  }
  if (S && S.result && S.result.id !== ackResult && S.phase === "ready") {
    modal = "result";
    const r = S.result;
    box.innerHTML = `<div class="scrim"><div class="card modal" role="dialog" aria-modal="true" aria-label="Done">
      <div class="muted">Freed</div><div class="big">${fmt(r.freed)}</div>
      <div class="muted">Free space: ${fmt(r.free_before)} → <b>${fmt(r.free_after)}</b></div>
      ${r.trashed ? `<p>${fmt(r.trashed)} went to the Trash. That space comes back when the Trash is emptied.</p>` : ""}
      ${r.failed.length ? `<div class="fails">${r.failed.slice(0, 8).map((f) => `<div><b>${esc(f.title)}</b>: ${esc(f.error)}</div>`).join("")}${r.failed.length > 8 ? `<div>…and ${r.failed.length - 8} more. Run <code>sweep history</code> for details.</div>` : ""}</div>` : ""}
      <div class="actions">${r.trashed ? `<button type="button" class="danger" id="emptyTrash">Empty the Trash…</button>` : ""}<button class="primary" type="button" id="ack">Done</button></div>
    </div></div>`;
    $("#ack").onclick = () => { ackResult = r.id; modal = null; box.innerHTML = ""; };
    if (r.trashed) $("#emptyTrash").onclick = () => confirmEmptyTrash(r.id);
    return;
  }
  if (modal === "cleaning" || modal === "result") { modal = null; box.innerHTML = ""; }
}

function confirmEmptyTrash(rid) {
  modal = "trash";
  $("#modal").innerHTML = `<div class="scrim"><div class="card modal" role="dialog" aria-modal="true" aria-label="Empty the Trash">
    <h2>Empty the whole Trash?</h2>
    <p class="muted">This permanently deletes everything in the Trash, including things that were there before. It can't be undone.</p>
    <div class="actions"><button type="button" id="no">Keep the Trash</button><button type="button" class="primary" id="yes">Empty the Trash</button></div></div></div>`;
  $("#no").onclick = () => { ackResult = rid; modal = null; $("#modal").innerHTML = ""; };
  $("#yes").onclick = async () => {
    $("#yes").disabled = true; $("#yes").textContent = "Emptying…";
    try { const r = await api("/api/empty-trash", {}); toast(r.ok ? "Trash emptied" : "Couldn't empty the Trash: " + (r.error || "denied")); }
    catch (e) { toast("Couldn't empty the Trash"); }
    ackResult = rid; modal = null; $("#modal").innerHTML = "";
  };
}

function confirmClean() {
  const s = selection();
  if (!s.items.length) return;
  const nrev = s.items.filter((i) => i.tier === "review").length;
  const line = (dot, label, amt, what) => `<div class="line"><span class="dot ${dot}"></span><div><div>${label}</div><div class="what">${what}</div></div><span class="amt">${amt}</span></div>`;
  let lines = "";
  if (s.del.length) lines += line("safe", "Delete for good", fmt(s.sum(s.del)), plural(s.del.length, "item") + " that rebuild themselves");
  if (s.tr.length) lines += line(s.tr.every((i) => i.tier === "safe") ? "safe" : "review", "Move to the Trash", fmt(s.sum(s.tr)), plural(s.tr.length, "item") + ", recoverable with Put Back");
  for (const c of s.cmd) lines += line(c.tier, esc(c.title), fmt(c.size), "runs " + esc(c.command));
  if (s.et.length) lines += line("review", "Empty the Trash", fmt(s.sum(s.et)), "permanent");
  modal = "confirm";
  $("#modal").innerHTML = `<div class="scrim"><div class="card modal" role="dialog" aria-modal="true" aria-label="Confirm">
    <h2>Clean ${fmt(s.total)}?</h2>
    <div class="muted">${nrev ? `Includes ${plural(nrev, "item")} marked Review: check them before you go.` : "Everything selected rebuilds itself or goes to the Trash."}</div>
    <div class="lines">${lines}</div>
    <div class="faint" style="margin-top:14px">Each item is checked again right before it's removed, and everything is logged (<code>sweep history</code>).</div>
    <div class="actions"><button type="button" id="no">Cancel</button><button type="button" class="primary" id="yes">Clean ${fmt(s.total)}</button></div>
  </div></div>`;
  $("#no").onclick = () => { modal = null; $("#modal").innerHTML = ""; };
  $("#yes").onclick = async () => {
    $("#yes").disabled = true;
    try {
      const r = await api("/api/clean", {ids: [...sel]});
      if (!r.ok) { toast(r.error || "Couldn't start"); modal = null; $("#modal").innerHTML = ""; return; }
      modal = "cleaning"; S.phase = "cleaning"; S.cleaning = {i: 0, n: s.items.length, title: ""}; renderModal();
    } catch (e) { toast("Couldn't start cleaning"); modal = null; $("#modal").innerHTML = ""; }
    setTimeout(tick, 300);
  };
  $("#yes").focus();
}

function showGone() {
  $("#modal").innerHTML = `<div class="scrim"><div class="card modal"><h2>Sweep has stopped</h2>
    <p class="muted">Open the Sweep app (or run <code>sweep</code>) to scan again. You can close this tab.</p></div></div>`;
}

$("#list").addEventListener("click", async (e) => {
  const t = e.target;
  if (t.matches("input[type=checkbox]")) return;
  const rv = t.closest("[data-reveal]");
  if (rv) { const r = await api("/api/reveal", {id: rv.dataset.reveal}).catch(() => ({ok: false})); toast(r.ok ? "Shown in Finder" : "Not found anymore"); return; }
  if (t.closest(".detail")) return;
  const more = t.closest("[data-more]");
  if (more) { showAll.add(more.dataset.more); renderList(); return; }
  const fold = t.closest("[data-fold]");
  if (fold) { const g = fold.dataset.fold; folded.has(g) ? folded.delete(g) : folded.add(g); renderList(); return; }
  const r = t.closest("[data-row]");
  if (r) { const id = r.dataset.row; openRows.has(id) ? openRows.delete(id) : openRows.add(id); renderList(); }
});
$("#list").addEventListener("keydown", (e) => {
  if ((e.key === "Enter" || e.key === " ") && e.target.matches("[data-fold],[data-row]")) { e.preventDefault(); e.target.click(); }
});
$("#list").addEventListener("change", (e) => {
  const t = e.target;
  if (t.dataset.sel) { t.checked ? sel.add(t.dataset.sel) : sel.delete(t.dataset.sel); }
  if (t.dataset.gsel) {
    const items = S.items.filter((i) => i.group === t.dataset.gsel && i.tier !== "info" && matches(i));
    const on = !items.every((i) => sel.has(i.id));
    items.forEach((i) => on ? sel.add(i.id) : sel.delete(i.id));
  }
  renderList(); renderTop();
});
$("#q").addEventListener("input", (e) => { query = e.target.value.trim(); renderList(); });
$("#recommended").onclick = () => { sel = new Set(S.items.filter((i) => i.default).map((i) => i.id)); renderList(); renderTop(); toast("Recommended selection"); };
$("#none").onclick = () => { sel = new Set(); renderList(); renderTop(); };
$("#rescan").onclick = async () => { await api("/api/scan", {}); scanId = -1; S.phase = "scanning"; S.items = []; renderList(); renderTop(); setTimeout(tick, 300); };
$("#clean").onclick = confirmClean;
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && (modal === "confirm" || modal === "trash")) { modal = null; $("#modal").innerHTML = ""; } });
window.addEventListener("pagehide", () => { try { navigator.sendBeacon("/api/bye?t=" + encodeURIComponent(T), new Blob([""], {type: "text/plain"})); } catch (e) {} });
tick();
</script>
</body>
</html>
"""


# ───────────────────────────── install ──────────────────────────────

APP_ID = "dev.sweep.app"
SHARE_DIR = H(".local", "share", "sweep")
BIN = H(".local", "bin", "sweep")
APP_BUNDLE = H("Applications", "Sweep.app")
PATH_LINE = 'export PATH="$HOME/.local/bin:$PATH"  # added by sweep'

ICON_JXA = r"""
ObjC.import('AppKit');
function run(argv) {
  const S = 1024;
  const rep = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(null, S, S, 8, 4, true, false, $.NSDeviceRGBColorSpace, 0, 0);
  const ctx = $.NSGraphicsContext.graphicsContextWithBitmapImageRep(rep);
  $.NSGraphicsContext.saveGraphicsState;
  $.NSGraphicsContext.setCurrentContext(ctx);
  const body = $.NSBezierPath.bezierPathWithRoundedRectXRadiusYRadius($.NSMakeRect(100, 100, 824, 824), 186, 186);
  const g = $.NSGradient.alloc.initWithStartingColorEndingColor(
    $.NSColor.colorWithSRGBRedGreenBlueAlpha(0.20, 0.55, 0.93, 1), $.NSColor.colorWithSRGBRedGreenBlueAlpha(0.0, 0.72, 0.58, 1));
  g.drawInBezierPathAngle(body, -55);
  let sym = $.NSImage.imageWithSystemSymbolNameAccessibilityDescription('sparkles', 'Sweep');
  if (sym && !sym.isNil()) {
    const cfg = $.NSImageSymbolConfiguration.configurationWithPointSizeWeight(400, 6)
      .configurationByApplyingConfiguration($.NSImageSymbolConfiguration.configurationWithPaletteColors($([$.NSColor.whiteColor])));
    sym = sym.imageWithSymbolConfiguration(cfg);
    const sz = sym.size;
    const k = Math.min(520 / sz.width, 520 / sz.height);
    const w = sz.width * k, h = sz.height * k;
    sym.drawInRectFromRectOperationFraction($.NSMakeRect((S - w) / 2, (S - h) / 2, w, h), $.NSZeroRect, $.NSCompositingOperationSourceOver, 1.0);
  }
  $.NSGraphicsContext.restoreGraphicsState;
  const png = rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $({}));
  png.writeToFileAtomically(argv[0], true);
}
"""


def make_icon(dest_icns):
    import tempfile
    tmp = tempfile.mkdtemp(prefix="sweep-icon-")
    try:
        base = os.path.join(tmp, "icon.png")
        rc, _, _ = run(["/usr/bin/osascript", "-l", "JavaScript", "-e", ICON_JXA, base], timeout=60)
        if rc != 0 or not os.path.exists(base):
            return False
        iconset = os.path.join(tmp, "Sweep.iconset")
        os.makedirs(iconset)
        for size in (16, 32, 128, 256, 512):
            for scale in (1, 2):
                px = size * scale
                name = "icon_%dx%d%s.png" % (size, size, "@2x" if scale == 2 else "")
                run(["/usr/bin/sips", "-z", str(px), str(px), base, "--out", os.path.join(iconset, name)], timeout=60)
        rc, _, _ = run(["/usr/bin/iconutil", "-c", "icns", iconset, "-o", dest_icns], timeout=60)
        return rc == 0 and os.path.exists(dest_icns)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def install(opts):
    src = os.path.realpath(__file__)
    if not os.path.isfile(src):
        sys.exit("Run install from a downloaded sweep.py file: python3 sweep.py install")
    os.makedirs(SHARE_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(BIN), exist_ok=True)
    dst = os.path.join(SHARE_DIR, "sweep.py")
    if src != os.path.realpath(dst):
        shutil.copyfile(src, dst)
    os.chmod(dst, 0o755)
    # Remember where this copy came from, so `sweep update` can fetch newer ones.
    source = os.environ.get("SWEEP_SOURCE") or ("" if src == os.path.realpath(dst) else os.path.dirname(src))
    if source:
        with open(os.path.join(SHARE_DIR, "source"), "w") as f:
            f.write(source + "\n")
    py = sys.executable or "/usr/bin/python3"
    with open(BIN, "w") as f:
        f.write('#!/bin/sh\n# sweep launcher (installed by sweep). Uninstall: sweep uninstall\n'
                'SWEEP="$HOME/.local/share/sweep/sweep.py"\n'
                'for py in "%s" /opt/homebrew/bin/python3 /usr/local/bin/python3 '
                '/Library/Frameworks/Python.framework/Versions/Current/bin/python3 /usr/bin/python3; do\n'
                '  [ -x "$py" ] && exec "$py" "$SWEEP" "$@"\n'
                'done\n'
                'echo "sweep needs Python 3. Install Apple\'s Command Line Tools: xcode-select --install" >&2\n'
                'exit 1\n' % py.replace('"', ''))
    os.chmod(BIN, 0o755)
    print("✓ command installed: %s" % short(BIN))

    # PATH
    on_path = os.path.dirname(BIN) in os.environ.get("PATH", "").split(":")
    shell = os.path.basename(os.environ.get("SHELL", "/bin/zsh"))
    rc_file = H(".bash_profile") if shell == "bash" else H(".zprofile")
    try:
        existing = open(rc_file).read() if os.path.exists(rc_file) else ""
    except OSError:
        existing = ""
    if not on_path and ".local/bin" not in existing:
        with open(rc_file, "a") as f:
            f.write("\n" + PATH_LINE + "\n")
        print("✓ added ~/.local/bin to your PATH in %s" % short(rc_file))
    elif not on_path:
        print("• ~/.local/bin is set up in %s" % short(rc_file))

    # Sweep.app (double-click to open the window; also findable in Spotlight)
    if os.path.isdir(APP_BUNDLE):
        shutil.rmtree(APP_BUNDLE)
    macos = os.path.join(APP_BUNDLE, "Contents", "MacOS")
    res = os.path.join(APP_BUNDLE, "Contents", "Resources")
    os.makedirs(macos)
    os.makedirs(res)
    with open(os.path.join(macos, "Sweep"), "w") as f:
        f.write('#!/bin/sh\n# Opens the Sweep window in your browser.\n'
                'mkdir -p "$HOME/Library/Logs/sweep"\n'
                'exec "$HOME/.local/bin/sweep" ui >>"$HOME/Library/Logs/sweep/app.log" 2>&1\n')
    os.chmod(os.path.join(macos, "Sweep"), 0o755)
    has_icon = make_icon(os.path.join(res, "Sweep.icns"))
    info = {"CFBundleName": "Sweep", "CFBundleDisplayName": "Sweep", "CFBundleIdentifier": APP_ID,
            "CFBundleExecutable": "Sweep", "CFBundlePackageType": "APPL", "CFBundleVersion": VERSION,
            "CFBundleShortVersionString": VERSION, "LSUIElement": True, "LSMinimumSystemVersion": "11.0",
            "NSHumanReadableCopyright": "Finds what's safe to delete on your Mac."}
    if has_icon:
        info["CFBundleIconFile"] = "Sweep"
    with open(os.path.join(APP_BUNDLE, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump(info, f)
    lsreg = ("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework"
             "/Support/lsregister")
    if os.path.exists(lsreg) and not FAKE_HOME:
        run([lsreg, "-f", APP_BUNDLE], timeout=30)
    print("✓ app installed: %s%s" % (short(APP_BUNDLE), "" if has_icon else " (without icon)"))
    print("\nDone. Open Sweep from Spotlight (⌘ Space, type Sweep), or run `sweep` in a new terminal.")
    if not opts.yes and sys.stdin.isatty() and os.environ.get("SWEEP_NO_OPEN") is None:
        try:
            if input("Open Sweep now? [Y/n] ").strip().lower() in ("", "y", "yes"):
                subprocess.Popen(["/usr/bin/open", APP_BUNDLE])
        except EOFError:
            pass
    return 0


def uninstall(opts):
    for p in (APP_BUNDLE, SHARE_DIR):
        if os.path.isdir(p):
            shutil.rmtree(p)
            print("✓ removed %s" % short(p))
    if os.path.isfile(BIN):
        os.unlink(BIN)
        print("✓ removed %s" % short(BIN))
    for rc_file in (H(".zprofile"), H(".bash_profile")):
        try:
            lines = open(rc_file).read().splitlines(True)
        except OSError:
            continue
        keep = [l for l in lines if l.strip() != PATH_LINE]
        if len(keep) != len(lines):
            with open(rc_file, "w") as f:
                f.writelines(keep)
            print("✓ removed the PATH line from %s" % short(rc_file))
    print("Sweep is uninstalled. Its history log stays in %s." % short(LOG_DIR))
    return 0


# ───────────────────── share on the network / update ─────────────────────
# `sweep share` serves this very file plus a bootstrap installer on your home network, so other
# Macs install with one pasted line. `sweep update` pulls the newest copy from wherever Sweep
# was installed from (a shared Mac or a folder).

BOOTSTRAP_SH = r'''#!/bin/bash
# Sweep installer for macOS. Installs for the current user only (no sudo, nothing system-wide).
#
#   From a copy or git clone of the sweep folder:   bash install.sh
#   From another Mac at home:          run `sweep share` on a Mac that has Sweep, then paste the
#                                      line it prints, e.g.  curl -fsSL http://Its-Name.local:8765/install | bash
#
# It finds Python 3 (or asks macOS to install Apple's Command Line Tools, which include it),
# then runs `sweep.py install`: the `sweep` command, plus Sweep.app in ~/Applications.
set -euo pipefail

SWEEP_URL="${SWEEP_URL:-}"

say() { printf '\033[1m%s\033[0m\n' "$*"; }

[ "$(uname -s)" = "Darwin" ] || { echo "Sweep only runs on macOS."; exit 1; }
[ "$(id -u)" != "0" ] || { echo "Run this as yourself, not with sudo."; exit 1; }

py_ok() { "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; }

find_python() {
  local c
  for c in /opt/homebrew/bin/python3 /usr/local/bin/python3 \
           /Library/Frameworks/Python.framework/Versions/Current/bin/python3 "$(command -v python3 || true)"; do
    # /usr/bin/python3 is only a stub until the Command Line Tools are installed: probing it
    # would pop up Apple's installer, so only use it once xcode-select reports the tools.
    [ -n "$c" ] && [ -x "$c" ] && [ "$c" != "/usr/bin/python3" ] && py_ok "$c" && { echo "$c"; return 0; }
  done
  if xcode-select -p >/dev/null 2>&1 && py_ok /usr/bin/python3; then echo /usr/bin/python3; return 0; fi
  return 1
}

if ! PY="$(find_python)"; then
  say "Sweep needs Python 3, which comes with Apple's free Command Line Tools."
  echo "A macOS window will open: click Install and wait for it to finish (a few minutes)."
  xcode-select --install >/dev/null 2>&1 || true
  for _ in $(seq 1 360); do            # wait up to 30 minutes
    sleep 5
    if PY="$(find_python)"; then break; fi
  done
  [ -n "${PY:-}" ] || { echo "Python is still missing. Run this installer again once the tools are installed."; exit 1; }
fi

HERE=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [ -n "$HERE" ] && [ -f "$HERE/sweep.py" ]; then
  SRC="$HERE/sweep.py"
  SOURCE="$HERE"
else
  [ -n "$SWEEP_URL" ] || { echo "sweep.py isn't next to this script. Run \`sweep share\` on a Mac that has Sweep and use the line it prints."; exit 1; }
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  say "Downloading Sweep from $SWEEP_URL"
  curl -fsSL "$SWEEP_URL/sweep.py" -o "$TMP/sweep.py"
  SRC="$TMP/sweep.py"
  SOURCE="$SWEEP_URL"
fi

say "Installing Sweep with $PY"
export SWEEP_SOURCE="$SOURCE"
# stdin may be the curl pipe, so read the "open now?" answer from the terminal when there is one.
if [ -t 1 ] && [ -r /dev/tty ] && [ -z "${SWEEP_NO_OPEN:-}" ]; then
  "$PY" "$SRC" install "$@" </dev/tty
else
  "$PY" "$SRC" install --yes "$@"
fi
'''


def lan_addresses():
    names = []
    rc, out, _ = run(["/usr/sbin/scutil", "--get", "LocalHostName"], timeout=5)
    if rc == 0 and out.strip():
        names.append(out.strip() + ".local")
    for iface in ("en0", "en1", "en2", "en3"):
        rc, out, _ = run(["/usr/sbin/ipconfig", "getifaddr", iface], timeout=5)
        if rc == 0 and out.strip() and out.strip() not in names:
            names.append(out.strip())
    return names


def share(opts):
    import ipaddress
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    payload = open(os.path.realpath(__file__), "rb").read()
    try:
        srv = ThreadingHTTPServer((opts.bind, opts.port), BaseHTTPRequestHandler)
    except OSError:
        srv = ThreadingHTTPServer((opts.bind, 0), BaseHTTPRequestHandler)
    port = srv.server_address[1]
    hosts = lan_addresses() if opts.bind in ("0.0.0.0", "") else [opts.bind]
    if not hosts:
        hosts = ["127.0.0.1"]
    lines = ["curl -fsSL http://%s:%d/install | bash" % (h, port) for h in hosts]

    class Handler(BaseHTTPRequestHandler):
        server_version = "sweep"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            client = self.client_address[0]
            try:
                local = ipaddress.ip_address(client.split("%")[0])
                tailnet = local.version == 4 and local in ipaddress.ip_network("100.64.0.0/10")  # Tailscale
                if not (local.is_private or local.is_loopback or local.is_link_local or tailnet):
                    return self._send(403, b"Sweep is only shared with your local network.\n", "text/plain")
            except ValueError:
                return self._send(403, b"forbidden\n", "text/plain")
            host = self.headers.get("Host", "")
            if not re.fullmatch(r"[A-Za-z0-9.\-]+:\d+", host):
                host = "%s:%d" % (hosts[0], port)
            base = "http://" + host
            path = self.path.split("?", 1)[0]
            if path == "/install":
                body = BOOTSTRAP_SH.replace('SWEEP_URL="${SWEEP_URL:-}"', 'SWEEP_URL="${SWEEP_URL:-%s}"' % base, 1)
                self._send(200, body.encode(), "text/x-shellscript; charset=utf-8")
            elif path == "/sweep.py":
                self._send(200, payload, "text/x-python; charset=utf-8")
            elif path == "/":
                page = ("<!doctype html><meta charset=utf-8><title>Sweep</title>"
                        "<body style='font:15px system-ui;max-width:640px;margin:60px auto;padding:0 20px'>"
                        "<h2>Install Sweep on this Mac</h2><p>Open Terminal and paste:</p>"
                        "<pre style='background:#f2f2f4;padding:12px;border-radius:8px;white-space:pre-wrap'>"
                        "curl -fsSL %s/install | bash</pre></body>" % base)
                self._send(200, page.encode(), "text/html; charset=utf-8")
            else:
                return self._send(404, b"not found\n", "text/plain")
            print("  %s  %s fetched %s" % (time.strftime("%H:%M:%S"), client, path), flush=True)

    srv.RequestHandlerClass = Handler
    print("Sharing Sweep %s on your network. On another Mac, open Terminal and paste:\n" % VERSION)
    print("    " + lines[0])
    for alt in lines[1:]:
        print("    (or by address:  %s)" % alt)
    print("\nMacs that already have Sweep can run `sweep update` while this is on.")
    print("Only devices on your local network are served. Press Ctrl+C to stop sharing.\n", flush=True)
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopped sharing.")
    finally:
        srv.server_close()
    return 0


def usable_git():
    git = shutil.which("git")
    # /usr/bin/git is a stub that pops an installer dialog when the Command Line Tools are missing.
    if git and os.path.realpath(git) == "/usr/bin/git" and run(["/usr/bin/xcode-select", "-p"], timeout=5)[0] != 0:
        return None
    return git


def update(opts):
    import tempfile
    import urllib.request
    try:
        source = open(os.path.join(SHARE_DIR, "source")).read().strip()
    except OSError:
        source = ""
    if opts.source:
        source = opts.source
    if not source:
        sys.exit("Don't know where to update from. Run the install line from `sweep share` again, "
                 "or: sweep update --from http://Other-Mac.local:8765")
    try:
        if re.match(r"https?://", source):
            with urllib.request.urlopen(source.rstrip("/") + "/sweep.py", timeout=20) as r:
                data = r.read()
        else:
            folder = os.path.expanduser(source)
            git = usable_git()
            if os.path.isdir(os.path.join(folder, ".git")) and git:
                print("Pulling the latest from git in %s" % short(folder))
                rc, out, err = run([git, "-C", folder, "pull", "--ff-only"], timeout=120,
                                    env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
                if rc != 0:
                    print("  git pull didn't work (%s); using the copy that's there." % (err or out).strip()[:200])
            with open(os.path.join(folder, "sweep.py"), "rb") as f:
                data = f.read()
    except Exception as e:
        sys.exit("Couldn't get Sweep from %s (%s). If it's another Mac, is `sweep share` running there?" % (source, e))
    try:
        compile(data, "sweep.py", "exec")
    except SyntaxError:
        sys.exit("What %s sent isn't a valid sweep.py; nothing changed." % source)
    m = re.search(rb'^VERSION = "([^"]+)"', data, re.M)
    if not m or b"def install(" not in data:
        sys.exit("What %s sent doesn't look like Sweep; nothing changed." % source)
    tmp = tempfile.mkdtemp(prefix="sweep-update-")
    try:
        new = os.path.join(tmp, "sweep.py")
        with open(new, "wb") as f:
            f.write(data)
        env = dict(os.environ, SWEEP_SOURCE=source, SWEEP_NO_OPEN="1")
        rc = subprocess.call([sys.executable, new, "install", "--yes"], env=env)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if rc == 0:
        print("Sweep %s → %s (from %s)" % (VERSION, m.group(1).decode(), source))
    return rc


# ──────────────────────────────── main ───────────────────────────────

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="sweep", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Find what is safe to delete on this Mac, and delete it.",
        epilog="examples:\n  sweep                     open the Sweep window\n"
               "  sweep tui                 pick inside the terminal\n"
               "  sweep scan                report only\n  sweep clean --dry-run     show what `clean` would do\n"
               "  sweep clean -y            remove all pre-selected safe items without asking\n"
               "  sweep scan --only projects,caches --min-size 100MB\n"
               "  sweep share               let other Macs at home install Sweep from this one\n"
               "  sweep update              get the newest Sweep from where it was installed from")
    p.add_argument("command", nargs="?", choices=["ui", "tui", "scan", "clean", "history", "install", "uninstall",
                                                    "share", "update"],
                   help="ui = window in your browser (default), tui = picker inside the terminal, "
                        "scan, clean, history, install, uninstall, share, update")
    p.add_argument("--no-browser", action="store_true", help="ui: print the address instead of opening it")
    p.add_argument("--json", action="store_true", help="scan: print JSON")
    p.add_argument("-y", "--yes", action="store_true", help="clean: don't ask")
    p.add_argument("--dry-run", action="store_true", help="clean: only show what would be removed")
    p.add_argument("--min-size", type=parse_size, default=parse_size("50MB"), metavar="SIZE",
                   help="hide items smaller than this (default 50MB; small caches are grouped)")
    p.add_argument("--idle-days", type=int, default=30, metavar="N",
                   help="projects changed in the last N days are not pre-selected (default 30)")
    p.add_argument("--app-days", type=int, default=90, metavar="N", help="flag apps not opened for N days (default 90)")
    p.add_argument("--large-size", type=parse_size, default=parse_size("1GB"), metavar="SIZE",
                   help="large-file threshold (default 1GB)")
    p.add_argument("--large-days", type=int, default=180, metavar="N",
                   help="large files must be untouched this long (default 180)")
    p.add_argument("--only", metavar="LIST", help="run only these scanners: " + ",".join(n for n, _ in SCANNERS))
    p.add_argument("--port", type=int, default=8765, help="share: port to serve on (default 8765)")
    p.add_argument("--bind", default="0.0.0.0", help=argparse.SUPPRESS)
    p.add_argument("--from", dest="source", metavar="URL_OR_FOLDER",
                   help="update: where to get Sweep, e.g. http://Other-Mac.local:8765 or ~/sweep")
    p.add_argument("--version", action="version", version="sweep " + VERSION)
    opts = p.parse_args(argv)
    opts.app_min = parse_size("100MB")
    opts.big_download = parse_size("200MB")

    if sys.platform != "darwin":
        sys.exit("sweep only runs on macOS.")
    if os.geteuid() == 0:
        sys.exit("Don't run sweep with sudo: it only cleans your own files and must run as you.")
    if opts.only:
        bad = set(x.strip() for x in opts.only.split(",")) - set(n for n, _ in SCANNERS)
        if bad:
            sys.exit("unknown scanner(s): %s" % ", ".join(sorted(bad)))
    if opts.command == "history":
        return print_history()
    if opts.command == "install":
        return install(opts)
    if opts.command == "uninstall":
        return uninstall(opts)
    if opts.command == "share":
        return share(opts)
    if opts.command == "update":
        return update(opts)
    tty = sys.stdin.isatty() and sys.stdout.isatty()
    remote = bool(os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"))
    cmd = opts.command or ("tui" if remote and tty else "ui")
    if cmd == "ui":
        return run_web(opts, open_browser=not (opts.no_browser or remote))
    if cmd == "tui" and not tty:
        sys.exit("The terminal picker needs a terminal. Use `sweep`, `sweep scan` or `sweep clean`.")

    try:
        env, cands, errors = scan(opts, show_progress=sys.stderr.isatty() and not opts.json)
    except KeyboardInterrupt:
        sys.stderr.write("\r\033[K")
        return 130

    if cmd == "scan":
        if opts.json:
            du = shutil.disk_usage(HOME)
            json.dump({"disk": {"total": du.total, "free": du.free}, "errors": errors,
                       "items": [c.to_json() for c in cands]}, sys.stdout, indent=2)
            print()
        else:
            print_report(cands, errors, color=sys.stdout.isatty())
        return 0
    if cmd == "tui":
        try:
            run_tui(cands, opts)
        except KeyboardInterrupt:
            pass
        return 0

    # clean: pre-selected safe items only
    sel = [c for c in cands if c.selected]
    P = Paint(sys.stdout.isatty())
    if not sel:
        print("Nothing safe to clean right now.")
        return 0
    for c in sel:
        print("  %8s  %s  %s" % (human(c.size), c.title, P(c.where, "2")))
    total = sum(c.size for c in sel)
    print("%s in %d items (all SAFE: they rebuild themselves)." % (P(human(total), "1;36"), len(sel)))
    if opts.dry_run:
        print("Dry run: nothing removed.")
        return 0
    if not opts.yes:
        if not sys.stdin.isatty():
            sys.exit("Refusing to clean without a terminal to confirm. Add --yes if you mean it.")
        if input("Delete these? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing removed.")
            return 0

    def prog(i, n, c):
        print("  [%d/%d] %s" % (i + 1, n, c.title))
    free0 = shutil.disk_usage(HOME).free
    res = clean(sel, prog)
    free1 = shutil.disk_usage(HOME).free
    print("Freed about %s (free space %s → %s)." % (human(res.freed), human(free0), human(free1)))
    for c, err in res.failed:
        print(P("  ✗ %s: %s" % (c.title, err), "31"))
    return 1 if res.failed else 0


if __name__ == "__main__":
    sys.exit(main() or 0)
