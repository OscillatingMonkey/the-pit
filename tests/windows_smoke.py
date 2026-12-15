"""Smoke test for The Pit on Windows (ADR-0014). Standard library only, against a throwaway
PIT_HOME, never the real vault.

    cargo build --release --features e2e
    set PIT_BIN=target\\release\\pit.exe
    python tests\\windows_smoke.py

Creating a vault and approving a change need a person at a terminal, and pexpect cannot drive
one on Windows. Those two steps talk to the agent's named pipe directly, with the password in
the request as the CLI would send it. Everything else goes through `pit`.
"""
import json, os, shutil, subprocess, sys, tempfile, threading, time

# pit prints UTF-8 (✓, ✗, →); the Windows console default code page cannot print or decode it.
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PIT = os.environ.get("PIT_BIN") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "release", "pit.exe")
SP = tempfile.mkdtemp(prefix="pit-smoke-")
HOME = os.path.join(SP, "pit-home")
PW = "correct horse battery staple lantern"
env = dict(os.environ, PIT_HOME=HOME, NO_COLOR="1")

def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond: sys.exit(1)

def sh(args, stdin=None, ok=True):
    r = subprocess.run([PIT] + args, input=stdin, capture_output=True, env=env, text=True,
                       encoding="utf-8", errors="replace", timeout=120)
    if ok and r.returncode != 0:
        print("FAILED:", args, r.stdout, r.stderr); sys.exit(1)
    return r

v = subprocess.run([PIT, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
if "(e2e build)" not in v:
    sys.exit("%s was built without --features e2e; it would use the real Credential Manager. "
             "Rebuild with: cargo build --release --features e2e" % PIT)

agent = subprocess.Popen([PIT, "agent", "--foreground"], env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                         encoding="utf-8", errors="replace")
try:
    first = agent.stderr.readline().strip()
    # Keep draining the agent's log so it never blocks on a full pipe.
    threading.Thread(target=lambda: [None for _ in agent.stderr], daemon=True).start()
    PIPE = first.rsplit(" ", 1)[-1]
    check(PIPE.startswith("\\\\.\\pipe\\the-pit-"), "the agent listens on a named pipe (%s)" % first)

    def raw(op, args, auth=None):
        for _ in range(50):
            try:
                f = open(PIPE, "r+b", buffering=0)
                break
            except OSError:
                time.sleep(0.1)
        else:
            sys.exit("cannot open " + PIPE)
        with f:
            f.write((json.dumps({"op": op, "args": args, "auth": auth, "client": "cli"}) + "\n").encode())
            data = b""
            while not data.endswith(b"\n"):
                try:
                    chunk = f.read(65536)
                except BrokenPipeError:
                    break
                if not chunk: break
                data += chunk
        return json.loads(data)

    r = sh(["agent"], ok=False)
    if "already running" not in r.stderr:
        print(subprocess.run(["icacls", HOME], capture_output=True, text=True, errors="replace").stdout)
    check(r.returncode != 0 and "already running" in r.stderr, "a second agent is refused" + ("" if "already running" in r.stderr else " — exit %s, stderr: %r" % (r.returncode, r.stderr)))

    r = raw("init", {"name": "smoke"}, {"password": PW})
    check(r.get("ok") and r["data"]["recovery_code"].startswith("PIT-R-"), "vault created")
    check(os.path.exists(os.path.join(HOME, "vault", "header.json")), "vault files written")

    acl = subprocess.run(["icacls", HOME], capture_output=True, text=True, errors="replace").stdout
    others = [w for w in ("Everyone", "BUILTIN\\Users", "Authenticated Users", "BUILTIN\\Administrators", "SYSTEM") if w in acl]
    check(not others, "the vault folder grants nobody else access (%s)" % (others or "owner only"))
    r = sh(["doctor"], ok=False)
    check("is private (owner-only access)" in r.stderr, "doctor sees the folder as private")

    r = raw("settings.set", {"key": "run_needs_approval", "value": "false"}, {"password": PW})
    check(r.get("ok"), "an approval answered with the password goes through")

    sh(["project", "add", "smoke", "--channels", "development"])
    sh(["set", "smoke/development", "FOO", "-d", "Smoke value"], stdin="bar-value\n")
    r = sh(["ls"])
    check("FOO" in r.stdout and "bar-value" not in r.stdout, "ls shows names, never values")

    r = sh(["run", "-c", "smoke/development", "--", "cmd", "/c", "if %FOO%==bar-value (exit 0) else (exit 3)"], ok=False)
    check(r.returncode == 0, "pit run gives the program its secrets (exit %d)" % r.returncode)
    r = sh(["run", "-c", "smoke/development", "--", "cmd", "/c", "exit 7"], ok=False)
    check(r.returncode == 7, "pit run passes on the program's exit code (%d)" % r.returncode)

    r = sh(["service", "status"])
    check("login service: not installed" in r.stdout and "agent: running" in r.stdout, "service status reads Task Scheduler")

    raw("shutdown", {})
    agent.wait(timeout=10)
    check(agent.returncode is not None, "the agent shuts down")
    try:
        open(PIPE, "r+b", buffering=0).close()
        gone = False
    except OSError:
        gone = True
    check(gone, "its pipe is gone with it")
    shutil.rmtree(HOME)
    check(not os.path.exists(HOME), "throwaway vault destroyed")
finally:
    if agent.poll() is None:
        agent.kill()
    shutil.rmtree(SP, ignore_errors=True)
print("all Windows smoke checks passed")
