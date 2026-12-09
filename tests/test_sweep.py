#!/usr/bin/env python3
"""Safety tests for sweep. Builds a fake home folder and runs sweep against it.

    python3 tests/test_sweep.py

Nothing outside the temporary fake home is touched: sweep's SWEEP_HOME sandbox mode
also emulates the Trash inside the fake home and skips system-wide scanners.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SWEEP = os.path.join(os.path.dirname(HERE), "sweep.py")
OLD = time.time() - 90 * 86400
MB = 1000 * 1000
FAILS = []


def check(cond, msg):
    print(("  ok    " if cond else "  FAIL  ") + msg)
    if not cond:
        FAILS.append(msg)


def write(path, data=b"x", size=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"\0" * size if size else data)


def age_tree(root, when=OLD):
    for d, dirs, files in os.walk(root):
        for n in files + dirs:
            p = os.path.join(d, n)
            if not os.path.islink(p):
                os.utime(p, (when, when))
    os.utime(root, (when, when))


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "init.defaultBranch=main"]
                   + list(args), cwd=cwd, check=True, capture_output=True)


def build_home(h):
    P = lambda *a: os.path.join(h, *a)
    # 1. old JS project in git: node_modules + ignored dist are safe, tracked build/ is source
    js = P("Documents", "projects", "old-js")
    write(os.path.join(js, "package.json"), b'{"name":"old"}')
    write(os.path.join(js, "index.js"), b"console.log(1)")
    write(os.path.join(js, "node_modules", "dep", "index.js"), size=2 * MB)
    write(os.path.join(js, "dist", "bundle.js"), size=2 * MB)
    write(os.path.join(js, "build", "release.sh"), size=2 * MB)
    write(os.path.join(js, ".gitignore"), b"node_modules\ndist\n")
    git(js, "init")
    git(js, "add", "package.json", "index.js", ".gitignore", "build")
    git(js, "commit", "-m", "init")
    age_tree(js)
    # 2. recently edited project: listed, never pre-selected
    new = P("Documents", "projects", "new-js")
    write(os.path.join(new, "package.json"), b"{}")
    write(os.path.join(new, "node_modules", "dep", "index.js"), size=2 * MB)
    # 3. python venvs: with and without a dependency file
    write(P("code", "py-old", "requirements.txt"), b"requests\n")
    write(P("code", "py-old", ".venv", "pyvenv.cfg"), b"home = /usr/bin\n")
    write(P("code", "py-old", ".venv", "lib", "big.so"), size=2 * MB)
    age_tree(P("code", "py-old"))
    write(P("code", "py-bare", "main.py"), b"print(1)")
    write(P("code", "py-bare", ".venv", "pyvenv.cfg"), b"home = /usr/bin\n")
    write(P("code", "py-bare", ".venv", "lib", "big.so"), size=2 * MB)
    age_tree(P("code", "py-bare"))
    # 4. look-alikes that must never be listed
    write(P("code", "notvenv", "env", "important.txt"), b"keep me")          # 'env' but not a virtualenv
    write(P("code", "lonely", "node_modules", "x.js"), size=2 * MB)          # no package.json next to it
    write(P("precious", "thesis.txt"), size=2 * MB)
    write(P("code", "linked", "package.json"), b"{}")
    os.symlink(P("precious"), P("code", "linked", "node_modules"))           # symlinked artifact
    write(P("code", "repo-as-vendor", "composer.json"), b"{}")
    write(P("code", "repo-as-vendor", "vendor", "lib.php"), size=2 * MB)     # not in git: review only
    for p in ("code",):
        age_tree(P(p))
    # 5. caches
    write(P("Library", "Caches", "com.example.Editor", "blob.bin"), size=2 * MB)
    write(P("Library", "Caches", "com.apple.Safari", "blob.bin"), size=2 * MB)
    write(P(".cache", "pip", "http", "wheel.whl"), size=2 * MB)
    write(P("Library", "Logs", "Example", "old.log"), size=2 * MB)
    # 6. downloads
    write(P("Downloads", "Tool-1.2.dmg"), size=21 * MB)
    write(P("Downloads", "report.pdf"), size=21 * MB)
    shutil.copyfile(P("Downloads", "report.pdf"), P("Downloads", "report (1).pdf"))
    write(P("Downloads", "photos.zip"), size=21 * MB)
    write(P("Downloads", "photos", "a.jpg"), b"jpg")
    write(P("Downloads", "same-name (1).txt"), b"different content")
    write(P("Downloads", "same-name.txt"), b"other")
    # 7. never touch
    write(P(".ssh", "id_ed25519"), b"secret")
    write(P("Documents", "taxes.pdf"), size=2 * MB)


def run_sweep(h, *args, env_extra=None):
    env = dict(os.environ, SWEEP_HOME=h)
    env.update(env_extra or {})
    return subprocess.run([sys.executable, SWEEP] + list(args), env=env, capture_output=True, text=True, timeout=600)


def main():
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="sweep-test-"))
    h = os.path.join(tmp, "home")
    os.makedirs(h)
    try:
        build_home(h)
        P = lambda *a: os.path.join(h, *a)
        common = ["--min-size", "1MB", "--only", "projects,caches,downloads,logs,leftovers,vms,xcode"]

        print("scan")
        r = run_sweep(h, "scan", "--json", *common)
        check(r.returncode == 0, "scan exits 0 (%s)" % r.stderr.strip()[-200:])
        data = json.loads(r.stdout)
        items = data["items"]
        by_path = {}
        for it in items:
            for p in it["paths"]:
                by_path[p] = it

        def item(*a):
            return by_path.get(P(*a))

        it = item("Documents", "projects", "old-js", "node_modules")
        check(it and it["tier"] == "safe" and it["selected_by_default"], "idle project's node_modules: safe, pre-selected")
        it = item("Documents", "projects", "old-js", "dist")
        check(it and it["tier"] == "safe" and it["selected_by_default"], "git-ignored dist/: safe, pre-selected")
        check(item("Documents", "projects", "old-js", "build") is None, "git-tracked build/ is never listed")
        it = item("Documents", "projects", "new-js", "node_modules")
        check(it and not it["selected_by_default"], "recently edited project: listed but not pre-selected")
        it = item("code", "py-old", ".venv")
        check(it and it["tier"] == "safe" and it["selected_by_default"], "venv with requirements.txt: safe")
        it = item("code", "py-bare", ".venv")
        check(it and it["tier"] == "review" and not it["selected_by_default"], "venv without dependency file: review")
        check(item("code", "notvenv", "env") is None, "a folder named env that isn't a venv is ignored")
        check(item("code", "lonely", "node_modules") is None, "node_modules without package.json is ignored")
        check(item("code", "linked", "node_modules") is None, "symlinked node_modules is ignored")
        it = item("code", "repo-as-vendor", "vendor")
        check(it and it["tier"] == "review", "ambiguous vendor/ outside git: review only")
        check(item("Library", "Caches", "com.example.Editor") is not None, "third-party app cache listed")
        check(item("Library", "Caches", "com.apple.Safari") is None, "Apple's own caches are left alone")
        check(item(".cache", "pip") is not None, "pip cache listed")
        it = item("Downloads", "report (1).pdf")
        check(it and it["tier"] == "safe" and it["action"] == "trash", "identical duplicate download: safe, to Trash")
        check(item("Downloads", "report.pdf") is None, "the original of a duplicate is kept")
        check(item("Downloads", "same-name (1).txt") is None, "different files with a (1) name are not duplicates")
        it = item("Downloads", "photos.zip")
        check(it and it["tier"] == "safe" and it["action"] == "trash", "already-extracted archive: safe, to Trash")
        it = item("Downloads", "Tool-1.2.dmg")
        check(it and it["action"] == "trash" and not it["selected_by_default"], "unknown installer: review, to Trash")
        all_paths = [p for it in items for p in it["paths"]]
        check(not any("/.ssh" in p for p in all_paths), "nothing under ~/.ssh is ever listed")
        check(not any(p.startswith(P("precious")) for p in all_paths), "symlink targets are never listed")
        check(all(p.startswith(h + "/") for p in all_paths), "every listed path is inside the home folder")

        print("clean --dry-run")
        r = run_sweep(h, "clean", "--dry-run", *common)
        check(r.returncode == 0 and os.path.isdir(P("Documents", "projects", "old-js", "node_modules")),
              "dry run removes nothing")

        print("clean -y")
        r = run_sweep(h, "clean", "-y", *common)
        check(r.returncode == 0, "clean exits 0 (%s)" % (r.stdout + r.stderr).strip()[-300:])
        gone = [("Documents", "projects", "old-js", "node_modules"), ("Documents", "projects", "old-js", "dist"),
                ("code", "py-old", ".venv"), ("Library", "Caches", "com.example.Editor"), (".cache", "pip"),
                ("Downloads", "report (1).pdf"), ("Downloads", "photos.zip")]
        for g in gone:
            check(not os.path.lexists(P(*g)), "removed: ~/" + "/".join(g))
        kept = [("Documents", "projects", "old-js", "build", "release.sh"), ("Documents", "projects", "old-js", "package.json"),
                ("Documents", "projects", "old-js", "index.js"), ("Documents", "projects", "new-js", "node_modules"),
                ("code", "py-bare", ".venv"), ("code", "notvenv", "env", "important.txt"), ("precious", "thesis.txt"),
                ("code", "linked", "node_modules"), ("code", "repo-as-vendor", "vendor"), ("Downloads", "report.pdf"),
                ("Downloads", "photos", "a.jpg"), ("Downloads", "Tool-1.2.dmg"), (".ssh", "id_ed25519"),
                ("Documents", "taxes.pdf"), ("Library", "Caches", "com.apple.Safari")]
        for k in kept:
            check(os.path.lexists(P(*k)), "kept: ~/" + "/".join(k))
        trashed = os.listdir(P(".Trash")) if os.path.isdir(P(".Trash")) else []
        check(any(n.startswith("report (1).pdf") for n in trashed), "duplicate went to the (sandbox) Trash, not deleted")
        r = run_sweep(h, "history")
        check("old-js" not in r.stdout and "node_modules" in r.stdout, "history logs what was removed")

        print("refuse() guard rails")
        env = dict(os.environ, SWEEP_HOME=h)
        code = r"""
import importlib.util, os, sys, json
spec = importlib.util.spec_from_file_location('sweep', sys.argv[1]); m = importlib.util.module_from_spec(spec); sys.modules['sweep'] = m; spec.loader.exec_module(m)
H = m.H
c = m.Cand('projects', 't')
t = m.Cand('trash', 't', action='empty_trash')
os.makedirs(H('Documents', 'repo', '.git'), exist_ok=True)
os.makedirs(H('ok', 'node_modules'), exist_ok=True)
os.makedirs(H('.Trash', 'x'), exist_ok=True)
res = {
 'home': m.refuse(m.HOME, c), 'documents': m.refuse(H('Documents'), c), 'ssh': m.refuse(H('.ssh', 'id_ed25519'), c),
 'outside': m.refuse('/etc/hosts', c), 'dotdot': m.refuse(H('ok', '..', 'ok'), c), 'relative': m.refuse('ok/node_modules', c),
 'symlink': m.refuse(H('code', 'linked', 'node_modules'), c), 'gitrepo': m.refuse(H('Documents', 'repo'), c),
 'trash_by_delete': m.refuse(H('.Trash', 'x'), c), 'trash_by_empty': m.refuse(H('.Trash', 'x'), t),
 'library': m.refuse(H('Library'), c), 'apps': m.refuse('/Applications/Safari.app', c),
 'fine': m.refuse(H('ok', 'node_modules'), c), 'gone': m.refuse(H('nope'), c),
}
print(json.dumps(res))
"""
        r = subprocess.run([sys.executable, "-c", code, SWEEP], env=env, capture_output=True, text=True)
        res = json.loads(r.stdout or "{}")
        for k in ("home", "documents", "ssh", "outside", "dotdot", "relative", "symlink", "gitrepo",
                  "trash_by_delete", "library", "apps"):
            check(bool(res.get(k)) and res.get(k) != "gone", "refused %-16s → %s" % (k, res.get(k)))
        check(res.get("fine") is None, "allowed a normal artifact")
        check(res.get("trash_by_empty") is None, "Trash contents only via Empty Trash")
        check(res.get("gone") == "gone", "missing path reported as gone")

        print("web UI security")
        proc = subprocess.Popen([sys.executable, SWEEP, "ui", "--no-browser"] + common,
                                env=dict(os.environ, SWEEP_HOME=h), stdout=subprocess.PIPE, text=True)
        try:
            url = proc.stdout.readline().strip()
            base, token = url.split("/?t=")
            port = base.rsplit(":", 1)[1]

            def req(path, token_hdr=None, method="GET", body=None, host=None, origin=None):
                rq = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None)
                if token_hdr:
                    rq.add_header("X-Sweep-Token", token_hdr)
                if body is not None:
                    rq.add_header("Content-Type", "application/json")
                if host:
                    rq.add_header("Host", host)
                if origin:
                    rq.add_header("Origin", origin)
                try:
                    with urllib.request.urlopen(rq, timeout=10) as resp:
                        return resp.status, resp.read()
                except urllib.error.HTTPError as e:
                    return e.code, e.read()

            check(req("/")[0] == 403, "page without token → 403")
            check(req("/?t=" + token)[0] == 200, "page with token → 200")
            check(req("/api/state")[0] == 403, "API without token → 403")
            check(req("/api/state", "wrong")[0] == 403, "API with wrong token → 403")
            check(req("/api/state", token, host="evil.example:" + port)[0] == 403, "foreign Host header → 403 (DNS rebinding)")
            check(req("/api/clean", token, "POST", {"ids": ["1-0"]}, origin="https://evil.example")[0] == 403,
                  "cross-origin POST → 403")
            for _ in range(200):
                st = json.loads(req("/api/state", token)[1])
                if st["phase"] == "ready":
                    break
                time.sleep(0.1)
            check(st["phase"] == "ready" and st["items"], "scan completes in the web UI")
            code_, body = req("/api/clean", token, "POST", {"ids": ["/etc/passwd", "../x"]})
            check(json.loads(body).get("ok") is False, "API ignores ids that aren't from its own scan")
            req("/api/quit", token, "POST", {})
            proc.wait(timeout=15)
            check(proc.returncode is not None, "server stops on quit")
        finally:
            if proc.poll() is None:
                proc.kill()

        print("share on the network, install from it, update")
        import re
        src = open(SWEEP).read()
        boot = re.search(r"BOOTSTRAP_SH = r'''(.*?)'''", src, re.S).group(1)
        check(open(os.path.join(os.path.dirname(SWEEP), "install.sh")).read() == boot,
              "install.sh matches the installer `sweep share` serves")
        proc = subprocess.Popen([sys.executable, SWEEP, "share", "--bind", "127.0.0.1", "--port", "0"],
                                env=dict(os.environ, SWEEP_HOME=h), stdout=subprocess.PIPE, text=True)
        try:
            line = ""
            for _ in range(10):
                line = proc.stdout.readline()
                if "curl" in line:
                    break
            m = re.search(r"(http://127\.0\.0\.1:\d+)/install", line)
            check(bool(m), "share prints an install line")
            base = m.group(1)

            def get(path, host=None):
                rq = urllib.request.Request(base + path)
                if host:
                    rq.add_header("Host", host)
                with urllib.request.urlopen(rq, timeout=10) as r:
                    return r.read()
            check(get("/sweep.py") == open(SWEEP, "rb").read(), "serves sweep.py unchanged")
            inst = get("/install").decode()
            check('SWEEP_URL="${SWEEP_URL:-%s}"' % base in inst, "installer points back at this Mac")
            inst2 = get("/install", host="x$(touch pwned):80").decode()
            check("pwned" not in inst2, "odd Host header can't inject into the installer")

            h2 = os.path.join(tmp, "home2")
            os.makedirs(h2)
            r = subprocess.run("curl -fsSL %s/install | bash" % base, shell=True, capture_output=True, text=True,
                               timeout=300, env=dict(os.environ, SWEEP_HOME=h2), stdin=subprocess.DEVNULL)
            share2 = os.path.join(h2, ".local", "share", "sweep")
            check(r.returncode == 0, "curl | bash install works (rc=%d %s)" % (r.returncode, r.stderr[-300:]))
            check(os.path.exists(os.path.join(share2, "sweep.py")) and
                  os.path.isdir(os.path.join(h2, "Applications", "Sweep.app")), "installed command and app")
            check(open(os.path.join(share2, "source")).read().strip() == base, "remembers where it came from")
            os.unlink(os.path.join(share2, "sweep.py"))
            r = run_sweep(h2, "update")
            check(r.returncode == 0 and os.path.exists(os.path.join(share2, "sweep.py")),
                  "update pulls from the sharing Mac (%s)" % (r.stdout + r.stderr).strip()[-200:])
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        r = run_sweep(h2, "update")
        check(r.returncode != 0 and "sweep share" in (r.stdout + r.stderr), "update explains when the share is off")
        r = run_sweep(h2, "update", "--from", os.path.dirname(SWEEP))
        check(r.returncode == 0, "update from a folder")
        check(open(os.path.join(share2, "source")).read().strip() == os.path.dirname(SWEEP),
              "folder becomes the new source")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n%s" % ("ALL PASSED" if not FAILS else "%d FAILED" % len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
