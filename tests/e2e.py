"""End-to-end tests for The Pit. Runs against a throwaway PIT_HOME, never ~/.the-pit.

    pip install pexpect
    cargo build --features e2e && python tests/e2e.py
    cargo build --release --features e2e && PIT_BIN=target/release/pit python tests/e2e.py

Binaries must be built with the e2e feature (ADR-0013): keychain items then stay in the
throwaway PIT_HOME and macOS never asks for the login Keychain password.
"""
import os, sys, json, re, subprocess, shutil, time, hmac, hashlib, struct, base64, stat
import pexpect

SP = os.environ.get("PIT_E2E_DIR") or __import__("tempfile").mkdtemp(prefix="pit-e2e-")
HOME = os.path.join(SP, "pit-home")
OUT = os.path.join(SP, "out")
PIT = os.environ.get("PIT_BIN", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "target", "debug", "pit"))
PW = "correct horse battery staple lantern"
PW2 = "violet orbit cascade marmalade tundra"
env = dict(os.environ, PIT_HOME=HOME, NO_COLOR="1")

def require_test_keychain(binary):
    if not os.path.exists(binary): return
    v = subprocess.run([binary, "--version"], capture_output=True, text=True).stdout
    if "(e2e build)" not in v:
        sys.exit("%s was built without --features e2e; it would use the login Keychain "
                 "and make macOS ask for your password. Rebuild with --features e2e." % binary)
require_test_keychain(PIT)

def SOCK(home):
    p = os.path.join(home, "run", "agent.sock")
    if len(p) < 100: return p
    return "/tmp/the-pit-%d-%s/agent.sock" % (os.getuid(), hashlib.sha256(home.encode()).hexdigest()[:12])

def sh(args, stdin=None, ok=True):
    r = subprocess.run([PIT] + args, input=stdin, capture_output=True, env=env, text=True, timeout=120)
    if ok and r.returncode != 0:
        print("FAILED:", args, r.stdout, r.stderr); sys.exit(1)
    return r

def spawn(args):
    return pexpect.spawn(PIT, args, env=env, encoding="utf-8", timeout=60)

def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond: sys.exit(1)

def approved(args):
    """Run a command that needs approval, answering with the password if asked."""
    p = spawn(args)
    if p.expect(["Password: ", pexpect.EOF]) == 0:
        p.sendline(PW); p.expect(pexpect.EOF)
    p.close()
    if p.exitstatus != 0:
        print("FAILED:", args, p.before); sys.exit(1)
    return p.before

# fresh
subprocess.run([PIT, "lock"], env=env, capture_output=True)
try:
    subprocess.run([PIT, "service", "x"], env=env, capture_output=True)
except Exception: pass
if os.path.exists(SOCK(HOME)):
    import socket
    s = socket.socket(socket.AF_UNIX);
    try:
        s.connect(SOCK(HOME)); s.sendall(b'{"op":"shutdown","args":{}}\n'); s.recv(100)
    except Exception: pass
shutil.rmtree(HOME, ignore_errors=True); shutil.rmtree(OUT, ignore_errors=True)
os.makedirs(OUT)

# 1. init
p = spawn(["init", "--name", "tester", "--no-touch-id"])
p.expect("New password: "); p.sendline("short")
p.expect("at least 12"); p.expect("New password: "); p.sendline("password password")
p.expect("too weak"); p.expect("New password: "); p.sendline(PW)
p.expect("Repeat it: "); p.sendline(PW)
p.expect(r"(PIT-R-[0-9A-Z\-]+)")
code = p.match.group(1)
last = code.split("-")[-2]
p.expect("type the last group"); p.sendline("WRONG")
p.expect("does not match"); p.expect("type the last group"); p.sendline(last)
p.expect("vault created"); p.expect(pexpect.EOF)
check(code.startswith("PIT-R-"), "init shows recovery code; weak passwords rejected")
mode = stat.S_IMODE(os.stat(HOME).st_mode)
check(mode == 0o700, f"home is 0700 ({oct(mode)})")
hdr = open(os.path.join(HOME, "vault/header.json")).read()
check(PW not in hdr and "tester" not in hdr, "header holds no password or owner name")
lib = open(os.path.join(HOME, "vault/library.sealed")).read()
check("tester" not in lib, "library file is ciphertext")

# Approval windows are tested on their own in 21f; elsewhere every approval is asked for.
approved(["settings", "approval_window_secs", "0"])

# 2. projects/channels/secrets
sh(["project", "add", "demo", "-d", "Demo app", "--channels", "production,development"])
sh(["set", "demo/development", "API_KEY", "-d", "The API key"], stdin="dev-value-123\n")
sh(["set", "demo/production", "API_KEY"], stdin="prod-value-456\n", ok=False)  # needs approval, no tty
r = sh(["set", "demo/production", "API_KEY"], stdin="x\n", ok=False)
check(r.returncode != 0 and "approval" in (r.stderr + r.stdout), "setting a protected-channel secret without a terminal is refused pending approval")
r = sh(["set", "demo", "SHARED_URL", "-p", "plain"], stdin="x\n", ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "a project secret inherited by a protected channel needs approval")
p = spawn(["set", "demo", "SHARED_URL", "-p", "plain", "-d", "Inherited by channels"])
p.expect("Value for SHARED_URL"); p.sendline("https://example.test")
p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
sh(["declare", "demo/development", "TODO_TOKEN", "-d", "Needed later"])
sh(["set", "demo/development", "SESSION", "--generate", "32", "--charset", "hex"])
sh(["set", "demo/development", "ADMIN_PIN", "-p", "hashed"], stdin="4321\n")
with open(os.path.join(OUT, "key.p8"), "wb") as f: f.write(b"\x00\x01binary-key\xff")
sh(["set", "demo/development", "SIGNING_KEY", "--file", os.path.join(OUT, "key.p8")])
r = sh(["ls"])
check("API_KEY" in r.stdout and "dev-value-123" not in r.stdout and "empty" in r.stdout, "ls shows names, never values")
r = sh(["needs"])
check("TODO_TOKEN" in r.stdout, "needs lists empty secrets")

# 3. verify (hashed)
r = sh(["verify", "demo/development", "ADMIN_PIN"], stdin="4321\n")
check("match" in r.stderr, "one-way secret verifies")
r = sh(["verify", "demo/development", "ADMIN_PIN"], stdin="0000\n", ok=False)
check(r.returncode == 1, "one-way secret rejects wrong value")

# 4. dotenv destination + push
os.makedirs(os.path.join(OUT, "app"))
r = sh(["dest", "add", "demo/development", "local", "--kind", "dotenv", "--set", f"path={OUT}/app/.env"], ok=False)
check(r.returncode != 0 and "approval required" in r.stderr, "adding a destination needs approval, even on an unprotected channel")
out = approved(["dest", "add", "demo/development", "local", "--kind", "dotenv", "--set", f"path={OUT}/app/.env", "--select", "*", "--select", "!SIGNING_KEY"])
check("one-way secrets it can never receive: ADMIN_PIN" in out, "adding a destination warns about one-way secrets it selects")
approved(["dest", "add", "demo/development", "keys", "--kind", "files", "--set", f"dir={OUT}/app/keys", "--select", "SIGNING_KEY"])
r = sh(["push", "demo/development", "--dry-run"])
check(not os.path.exists(os.path.join(OUT, "app/.env")), "dry run writes nothing")
r = sh(["push", "demo/development", "-y"])
envtext = open(os.path.join(OUT, "app/.env")).read()
check("API_KEY=dev-value-123" in envtext and "SHARED_URL=https://example.test" in envtext, "dotenv push writes channel + inherited values")
check("ADMIN_PIN" not in envtext and "TODO_TOKEN" not in envtext, "one-way and empty secrets are not pushed")
check(stat.S_IMODE(os.stat(os.path.join(OUT, "app/.env")).st_mode) == 0o600, ".env written 0600")
check(open(os.path.join(OUT, "app/keys/key.p8"), "rb").read() == b"\x00\x01binary-key\xff", "binary file secret delivered byte-exact")

# 5. absorb: a tool writes a new value into the rendered file
open(os.path.join(OUT, "app/.env"), "a").write("EXTRA=1\n")
txt = open(os.path.join(OUT, "app/.env")).read().replace("dev-value-123", "rotated-by-tool")
open(os.path.join(OUT, "app/.env"), "w").write(txt)
r = sh(["push", "demo/development", "local", "-y"], ok=False)
check(r.returncode != 0 and "EXTRA" in (r.stderr + r.stdout), "push refuses to erase a value only the file holds")
r = sh(["absorb", "demo/development", "local"])
check("updated API_KEY" in r.stdout, "absorb pulls changed value back")

# 6. git guard
gitdir = os.path.join(OUT, "repo"); os.makedirs(gitdir); subprocess.run(["git", "init", "-q", gitdir])
approved(["dest", "add", "demo/development", "ingit", "--kind", "dotenv", "--set", f"path={gitdir}/.env"])
r = sh(["push", "demo/development", "ingit", "-y"], ok=False)
check("not ignored" in (r.stdout + r.stderr), "refuses to write an un-ignored file in a git repo")
open(os.path.join(gitdir, ".gitignore"), "w").write(".env\n")
r = sh(["push", "demo/development", "ingit", "-y"])
check(os.path.exists(os.path.join(gitdir, ".env")), "writes once git-ignored")
sh(["dest", "rm", "demo/development", "ingit"])

# 7. collision guard: dev may not push to production's address
sh(["dest", "add", "demo/production", "local", "--kind", "dotenv", "--set", f"path={OUT}/prod.env"], ok=False)
p = spawn(["dest", "add", "demo/production", "local", "--kind", "dotenv", "--set", f"path={OUT}/prod.env"])
p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
approved(["dest", "add", "demo/development", "sneaky", "--kind", "dotenv", "--set", f"path={OUT}/prod.env"])
r = sh(["push", "demo/development", "sneaky", "-y"], ok=False)
check("protected channel" in (r.stdout + r.stderr), "unprotected channel cannot push to a protected channel's address")
sh(["dest", "rm", "demo/development", "sneaky"])

# 8. protected push requires approval; wrong password denied
p = spawn(["push", "demo/production", "-y"])
p.expect("approval needed"); p.expect("Password: "); p.sendline("wrong wrong wrong")
p.expect("approval needed"); p.expect("Password: "); p.sendline(PW)
p.expect(pexpect.EOF)
r = sh(["log", "--event", "push", "-n", "5"])
check("prod.env" in r.stdout, "approved protected push happened and is logged")

# 9. reveal needs approval
p = spawn(["reveal", "demo/development", "API_KEY"])
p.expect("Password: "); p.sendline(PW); p.expect("rotated-by-tool"); p.expect(pexpect.EOF)
check(True, "reveal works with approval")
r = sh(["reveal", "demo/development", "API_KEY"], ok=False)
check(r.returncode != 0 and "rotated-by-tool" not in r.stdout, "reveal without a terminal is not answered")

# 10. elevate window
p = spawn(["elevate", "--for", "2m"]); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
r = sh(["reveal", "demo/development", "API_KEY"])
check("rotated-by-tool" in r.stdout, "elevation window allows reveal without re-prompt")

# 10b. uninstalling and reinstalling the program keeps the vault: stop the agent, delete the
# binary, install a fresh copy somewhere else, and everything is still there.
import socket
def stop_agent():
    try:
        s = socket.socket(socket.AF_UNIX); s.connect(SOCK(HOME)); s.sendall(b'{"op":"shutdown","args":{},"client":"cli"}\n'); s.recv(200)
    except Exception: pass
    time.sleep(1)
def vault_files():
    out = {}
    for root, _, files in os.walk(os.path.join(HOME, "vault")):
        for f in files:
            fp = os.path.join(root, f); out[fp] = hashlib.sha256(open(fp, "rb").read()).hexdigest()
    return out
listing = sh(["ls"]).stdout
sh(["lock"]); stop_agent()
before = vault_files()
old_bin = os.path.join(SP, "bin-old", "pit"); os.makedirs(os.path.dirname(old_bin)); shutil.copy2(PIT, old_bin)
shutil.rmtree(os.path.dirname(old_bin))
check(before and vault_files() == before, "removing the program leaves every vault file untouched")
new_bin = os.path.join(SP, "bin-new", "pit"); os.makedirs(os.path.dirname(new_bin)); shutil.copy2(PIT, new_bin)
p = pexpect.spawn(new_bin, ["unlock"], env=env, encoding="utf-8", timeout=60); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
r = subprocess.run([new_bin, "ls"], capture_output=True, env=env, text=True)
check(r.stdout == listing, "a fresh install lists the same projects, secrets and fingerprints")
p = pexpect.spawn(new_bin, ["elevate"], env=env, encoding="utf-8", timeout=60); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
r = subprocess.run([new_bin, "reveal", "demo/development", "API_KEY"], capture_output=True, env=env, text=True)
check("rotated-by-tool" in r.stdout, "a fresh install opens the same values")
stop_agent(); shutil.rmtree(os.path.dirname(new_bin))
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
p = spawn(["elevate"]); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)

# 11. run injects env and files
r = subprocess.run([PIT, "run", "-c", "demo/development", "--", "sh", "-c", 'echo "$API_KEY|$SHARED_URL"; cat "$PIT_FILE_SIGNING_KEY" | wc -c'], capture_output=True, env=env, text=True)
check("rotated-by-tool|https://example.test" in r.stdout and "13" in r.stdout, "pit run injects env and file secrets")
leftover = [d for d in os.listdir(os.environ.get("TMPDIR", "/tmp")) if d.startswith("pit-run-")]
check(not leftover, "run cleans up its file folder")

# 11b. review regressions: path guards, templates, declare
os.symlink(HOME, os.path.join(OUT, "pitlink"))
for bad in [f"{OUT}/pitlink/vault/header.json", f"{OUT}/app/../../{os.path.basename(SP)}/pit-home/vault/x.env" if False else f"{HOME}/../{os.path.basename(HOME)}/vault/x.env"]:
    approved(["dest", "add", "demo/development", "bad", "--kind", "dotenv", "--set", f"path={bad}"])
    r = sh(["push", "demo/development", "bad", "-y", "--force"], ok=False)
    check(r.returncode != 0 and "own folder" in (r.stdout + r.stderr), "destination cannot reach the vault via symlink or .. (" + bad.split("/")[-3] + ")")
    sh(["dest", "rm", "demo/development", "bad"])
check(json.load(open(os.path.join(HOME, "vault/header.json")))["format"] == "the-pit/1", "vault header untouched")
approved(["dest", "add", "demo/development", "leak", "--kind", "dotenv", "--set", f"path={OUT}/x-{{API_KEY}}.env"])
r = sh(["push", "demo/development", "leak", "--dry-run"], ok=False)
check("plain secrets" in (r.stdout + r.stderr) and "rotated" not in (r.stdout + r.stderr), "destination settings refuse sealed secrets")
sh(["dest", "rm", "demo/development", "leak"])
r = sh(["declare", "demo/development", "API_KEY", "-p", "hashed"], ok=False)
check(r.returncode != 0 and "already exists" in r.stderr, "declare never changes an existing secret")

# 12. log integrity + tamper detection
r = sh(["log", "-n", "200"])
check("log intact" in r.stderr, "audit log chain verifies")
logp = os.path.join(HOME, "log/audit.log")
lines = open(logp).read().splitlines()
bak = list(lines)
del lines[3]
open(logp, "w").write("\n".join(lines) + "\n")
r = sh(["log"])
check("ALTERED" in r.stderr, "deleting a log line is detected")
open(logp, "w").write("\n".join(bak) + "\n")

# 13. backups: every change, list, diff
NAS = os.path.join(OUT, "nas")
r = sh(["backup", "target", "nas", "--kind", "dir", "--path", NAS])
snaps = sorted(os.listdir(NAS))
check(len(snaps) == 1 and snaps[0].endswith(".pitvault"), "adding a target sends it the current vault")
r = sh(["backup", "sync"])
check("nas: already up to date" in r.stderr, "sync sends nothing when every target is current")
snap = open(os.path.join(NAS, snaps[0])).read()
check("rotated-by-tool" not in snap and "dev-value" not in snap, "snapshot holds ciphertext only")
r = sh(["backup", "inspect", os.path.join(NAS, snaps[0])])
check("checksums verified" in r.stderr, "snapshot inspect verifies checksums")
sh(["set", "demo/development", "BACKUP_PROBE", "-d", "probe"], stdin="probe-value-1\n")
deadline = time.time() + 30
while len(os.listdir(NAS)) < 2 and time.time() < deadline: time.sleep(0.5)
check(len(os.listdir(NAS)) >= 2, "a change is backed up automatically within seconds")
r = sh(["backup", "list"])
check(re.search(r"^\s+1\s+\d{4}-", r.stdout, re.M) and "nas" in r.stdout, "backup list shows every backup and where it is")
r = sh(["backup", "diff", "nas:" + snaps[0]])
out = r.stdout + r.stderr
check("secret" in out and "demo/development BACKUP_PROBE" in out and "probe-value" not in out, "diff of a backup against now names what changed, never values")
r = sh(["backup", "diff", "2", "1"])
check("demo/development BACKUP_PROBE" in (r.stdout + r.stderr), "diff between two backups")
r = sh(["backup", "status"])
check("up to date" in r.stdout, "status shows each target holds the current vault")
r = sh(["backup", "target", "away", "--kind", "ssh", "--dest", "nobody@127.0.0.1:pit"], ok=False)
check(r.returncode != 0 and "will retry" in r.stderr, "an unreachable target is reported and kept for retry")
r = sh(["backup", "status"])
check(re.search(r"away[\s\S]*nothing sent yet[\s\S]*✗", r.stdout) is not None, "status shows the target is behind, and why")
sh(["backup", "untarget", "away"])

# 13b. ssh and rclone targets (stand-in tools that act on local folders)
FAKE_REMOTE = os.path.join(OUT, "remote-home"); FAKE_RCLONE = os.path.join(OUT, "rclone-store")
os.makedirs(FAKE_REMOTE); os.makedirs(FAKE_RCLONE)
real_path = env["PATH"]
env["PATH"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fakes") + ":" + real_path
env["FAKE_REMOTE"] = FAKE_REMOTE; env["FAKE_RCLONE"] = FAKE_RCLONE
sh(["backup", "target", "box", "--kind", "ssh", "--dest", "me@backup-box.invalid:~/the pit backups"])
remote_dir = os.path.join(FAKE_REMOTE, "the pit backups")
check(os.path.isdir(remote_dir) and stat.S_IMODE(os.stat(remote_dir).st_mode) == 0o700 and any(n.endswith(".pitvault") for n in os.listdir(remote_dir)), "ssh target: folder made private, backup sent (paths with spaces)")
sh(["backup", "target", "drive", "--kind", "rclone", "--remote", "gdrive:the-pit-backups"])
check(any(n.endswith(".pitvault") for n in os.listdir(os.path.join(FAKE_RCLONE, "the-pit-backups"))), "rclone target: backup sent")
r = sh(["backup", "list"])
check("box" in r.stdout and "drive" in r.stdout, "list covers ssh and rclone targets")
r = sh(["backup", "diff", "box:1"])
check("no differences" in r.stderr, "diff reads a backup back over ssh")
r = sh(["backup", "diff", "drive:latest"])
check("no differences" in r.stderr, "diff reads a backup back through rclone")
r = sh(["backup", "list", "--from", "ssh:me@backup-box.invalid:the pit backups"])
check(re.search(r"^\s+1\s", r.stdout, re.M) is not None, "a target written out on the command line can be listed (recovery on a new machine)")
sh(["backup", "untarget", "box"]); sh(["backup", "untarget", "drive"])
env["PATH"] = real_path
p = spawn(["backup", "bundle", "--project", "demo", "--out", os.path.join(OUT, "demo.pitbundle"), "--passphrase"])
p.expect("Bundle passphrase: "); p.sendline(PW2); p.expect("Repeat it: "); p.sendline(PW2); p.expect(pexpect.EOF)
b = open(os.path.join(OUT, "demo.pitbundle")).read()
check("rotated-by-tool" not in b, "bundle is encrypted")

# 14. lock / unlock
sh(["lock"])
r = sh(["ls"], ok=False)
check(r.returncode != 0 and "locked" in r.stderr, "locked pit refuses")
p = spawn(["unlock"]); p.expect("Password: "); p.sendline("nope nope nope nope"); p.expect("denied"); p.expect(pexpect.EOF)
p = spawn(["unlock", "--for", "10m"]); p.expect("Password: "); p.sendline(PW); p.expect("unlocked for"); p.expect(pexpect.EOF)
check(True, "unlock with password")
r = subprocess.run([PIT, "run", "-c", "demo/development", "--", "true"], capture_output=True, env=env, text=True, stdin=subprocess.DEVNULL)
check(r.returncode != 0 and "approval" in r.stderr, "pit run needs approval outside an elevation window")

# 15. TOTP
p = spawn(["mfa", "totp"])
p.expect(r"enter this key by hand: ([A-Z2-7]+)")
secret = p.match.group(1)
def totp(sec, t=None):
    key = base64.b32decode(sec + "=" * (-len(sec) % 8))
    c = int((t or time.time()) // 30)
    h = hmac.new(key, struct.pack(">Q", c), hashlib.sha1).digest()
    o = h[19] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
p.expect("Code shown in the app: "); p.sendline(totp(secret))
p.expect("Password: "); p.sendline(PW)
p.expect("authenticator enrolled"); p.expect(pexpect.EOF)
sh(["lock"])
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect("Authenticator code: ")
time.sleep(31)
p.sendline(totp(secret)); p.expect("unlocked"); p.expect(pexpect.EOF)
check(True, "TOTP enrolled and required at unlock")

# 16. recovery: forgot password
sh(["lock"])
p = spawn(["recover"]); p.expect("Code: "); p.sendline(code)
p.expect("New password: "); p.sendline(PW2); p.expect("Repeat it: "); p.sendline(PW2)
p.expect("password replaced"); p.expect(pexpect.EOF)
sh(["lock"])
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect("denied"); p.expect(pexpect.EOF)
time.sleep(1)
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW2); p.expect("Authenticator code: "); time.sleep(31); p.sendline(totp(secret)); p.expect("unlocked"); p.expect(pexpect.EOF)
check(True, "recovery code resets the password; old password stops working")

# 17. split recovery into shares, recover with 2 of 3
p = spawn(["recovery", "rotate", "--split", "2-of-3"])
p.expect("Authenticator code or password: "); p.sendline(PW2)
p.expect(r"share 1: (PIT-S-\S+)"); s1 = p.match.group(1)
p.expect(r"share 2: (PIT-S-\S+)")
p.expect(r"share 3: (PIT-S-\S+)"); s3 = p.match.group(1)
p.expect("Press Enter"); p.sendline(""); p.expect(pexpect.EOF)
sh(["lock"])
p = spawn(["recover"]); p.expect("Code: "); p.sendline(code); p.expect("denied"); p.expect(pexpect.EOF)
time.sleep(1)
p = spawn(["recover"]); p.expect("Code: "); p.sendline(s1 + "," + s3)
p.expect("New password: "); p.sendline(PW); p.expect("Repeat it: "); p.sendline(PW); p.expect("password replaced"); p.expect(pexpect.EOF)
check(True, "old recovery code revoked; 2-of-3 shares recover")

# 18. bundle import into a second vault
HOME2 = os.path.join(SP, "pit-home-2"); shutil.rmtree(HOME2, ignore_errors=True)
env2 = dict(env, PIT_HOME=HOME2)
p = pexpect.spawn(PIT, ["init", "--name", "other", "--no-touch-id"], env=env2, encoding="utf-8", timeout=60)
p.expect("New password: "); p.sendline(PW2); p.expect("Repeat it: "); p.sendline(PW2)
p.expect(r"(PIT-R-[0-9A-Z\-]+)"); c2 = p.match.group(1)
p.expect("type the last group"); p.sendline(c2.split("-")[-2]); p.expect(pexpect.EOF)
p = pexpect.spawn(PIT, ["backup", "import", os.path.join(OUT, "demo.pitbundle"), "--passphrase"], env=env2, encoding="utf-8", timeout=60)
p.expect("Bundle passphrase: "); p.sendline(PW2); p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
p = pexpect.spawn(PIT, ["elevate"], env=env2, encoding="utf-8", timeout=60); p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
r = subprocess.run([PIT, "reveal", "demo/development", "API_KEY"], env=env2, capture_output=True, text=True)
check("rotated-by-tool" in r.stdout, "passphrase bundle imports into another vault and values survive")
p = pexpect.spawn(PIT, ["emergency", "destroy"], env=env2, encoding="utf-8", timeout=60)
p.expect(r"Type (DESTROY [0-9a-f]+)"); p.sendline(p.match.group(1)); p.expect(pexpect.EOF)
import socket
def shutdown(home):
    try:
        s = socket.socket(socket.AF_UNIX); s.connect(SOCK(home)); s.sendall(b'{"op":"shutdown","args":{},"client":"cli"}\n'); s.recv(200)
    except Exception: pass
shutdown(HOME2); shutil.rmtree(HOME2, ignore_errors=True)

# 19. MCP
mcp = subprocess.Popen([PIT, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
def rpc(i, method, params=None):
    mcp.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}) + "\n"); mcp.stdin.flush()
    return json.loads(mcp.stdout.readline())
init = rpc(1, "initialize", {"protocolVersion": "2025-06-18"})
check(init["result"]["serverInfo"]["name"] == "the-pit", "MCP initialize")
tools = [t["name"] for t in rpc(2, "tools/list")["result"]["tools"]]
check("pit_push" in tools and not any("reveal" in t for t in tools), "MCP exposes no reveal tool")
check("pit_versions" in tools, "MCP lists versions (fingerprints only)")
lst = rpc(3, "tools/call", {"name": "pit_list", "arguments": {}})["result"]["content"][0]["text"]
check("API_KEY" in lst and "rotated-by-tool" not in lst, "MCP list shows names only")
gen = rpc(4, "tools/call", {"name": "pit_generate", "arguments": {"scope": "demo/development", "name": "API_KEY"}})["result"]
check(gen.get("isError") and "already has a value" in gen["content"][0]["text"], "MCP cannot overwrite a set secret")
push = rpc(5, "tools/call", {"name": "pit_push", "arguments": {"project": "demo", "channel": "development", "destinations": ["local"]}})["result"]
txt = push["content"][0]["text"]
m = re.search(r'ticket="([0-9a-f]+)"', txt)
check(push.get("isError") and m, "MCP push waits for approval with a ticket")
ticket = m.group(1)
p = spawn(["approve", ticket]); p.expect("assword: "); p.sendline(PW); p.expect("approved"); p.expect(pexpect.EOF)
push = rpc(6, "tools/call", {"name": "pit_push", "arguments": {"project": "demo", "channel": "development", "destinations": ["local"], "ticket": ticket}})["result"]
check(not push.get("isError"), "MCP push proceeds with the approved ticket")
again = rpc(7, "tools/call", {"name": "pit_push", "arguments": {"project": "demo", "channel": "development", "destinations": ["local"], "ticket": ticket}})["result"]
check(again.get("isError"), "an approval ticket is single-use")
mcp.stdin.close(); mcp.wait()
r = sh(["log", "--event", "push", "-n", "3"])
check("mcp (" in r.stdout, "log records the MCP client as the actor")

# 20. emergency export (plaintext tree)
p = spawn(["emergency", "export", "--out", os.path.join(OUT, "dump"), "--plaintext"])
p.expect(r"Continue\?"); p.sendline("y")
if p.expect(["assword: ", pexpect.EOF]) == 0:
    p.sendline(PW); p.expect(pexpect.EOF)
dump = open(os.path.join(OUT, "dump/demo/development/secrets.env")).read()
check("API_KEY=rotated-by-tool" in dump, "emergency export dumps every secret")

# 21. snapshot restore round trip
snapfile = os.path.join(NAS, snaps[0])
p = spawn(["backup", "restore", snapfile]); p.expect(r"Replace"); p.sendline("y"); p.expect("restored"); p.expect(pexpect.EOF)
p = spawn(["unlock"]); p.expect("assword: "); p.sendline(PW); p.expect("unlocked"); p.expect(pexpect.EOF)
r = sh(["ls", "demo"])
check("API_KEY" in r.stdout, "snapshot restores and opens with the password current at the time")

# 21b. review regressions: log truncation, library rollback, factor guessing
logp = os.path.join(HOME, "log/audit.log")
full = open(logp).read().splitlines()
open(logp, "w").write("\n".join(full[:2]) + "\n")
r = sh(["log"])
check("ALTERED" in r.stderr, "cutting the end of the log is detected")
open(logp, "w").write("\n".join(full) + "\n")
sh(["set", "demo/development", "BUMP"], stdin="1\n")
hist = sorted(os.listdir(os.path.join(HOME, "vault/history")))
libp = os.path.join(HOME, "vault/library.sealed")
cur = open(libp, "rb").read()
open(libp, "wb").write(open(os.path.join(HOME, "vault/history", hist[0]), "rb").read())
sh(["lock"])
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect("older than"); p.expect(pexpect.EOF)
check(True, "an older library swapped in is refused")
open(libp, "wb").write(cur)
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect("unlocked"); p.expect(pexpect.EOF)
import socket as _s
def raw(op, args, auth=None, client="cli"):
    c = _s.socket(_s.AF_UNIX); c.connect(SOCK(HOME))
    c.sendall((json.dumps({"op": op, "args": args, "auth": auth, "client": client}) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = c.recv(65536)
        if not chunk: break
        data += chunk
    return json.loads(data)
codes = []
for i in range(8):
    codes.append(raw("secret.reveal", {"scope": "demo/development", "name": "API_KEY"}, {"totp": "%06d" % i})["error"]["code"])
check(codes[:3] == ["denied"] * 3 and all(c in ("throttled", "locked") for c in codes[3:]), f"guessing codes at the gate is throttled after 3 tries ({codes})")

# 21c. one-way secrets in a channel that pushes them
r = sh(["set", "demo/development", "NEW_PIN", "-p", "hashed"], stdin="9999\n", ok=False)
check(r.returncode != 0 and "pushed to" in r.stderr and "local (dotenv)" in r.stderr, "storing a pushed secret one-way needs confirmation")
r = sh(["ls", "demo"])
check("NEW_PIN" not in r.stdout, "an unconfirmed one-way secret is not created")
p = spawn(["set", "demo/development", "NEW_PIN", "-p", "hashed"]); p.expect("Value for"); p.sendline("9999")
p.expect("anyway"); p.sendline("y"); p.expect("set"); p.expect(pexpect.EOF)
r = sh(["ls", "demo"])
check("one-way but pushed to 1 destination" in r.stdout, "listing flags one-way secrets a destination expects")
r = raw("secret.edit", {"scope": "demo/development", "name": "API_KEY", "protection": "hashed"})
check(r.get("error", {}).get("code") == "confirm" and "pushed to" in r["error"]["message"], "switching a pushed secret to one-way needs confirmation")
r = sh(["ls", "demo"])
check(re.search(r"API_KEY\s.*sealed", r.stdout) is not None, "a refused switch leaves the secret sealed")
r = sh(["push", "demo/development", "local", "--dry-run", "--force"])
check("ADMIN_PIN NOT sent" in r.stderr, "push says loudly which one-way secrets were not sent")
r = raw("secret.declare", {"scope": "demo/development", "name": "AI_PIN", "protection": "hashed", "confirmed": True}, client="mcp")
check(r.get("error", {}).get("code") == "confirm", "an AI client cannot confirm a one-way secret that would be pushed")

# 21d. import a .env file
envf = os.path.join(OUT, "import.env")
open(envf, "w").write("# Mail service key.\nMAIL_KEY=mk-111-zzz\nexport QUOTED=\"a b\"\nAPI_KEY=something-else\nNEW_EMPTY=\n")
r = sh(["import", "env", envf, "--to", "demo/development", "--dry-run"])
check("MAIL_KEY" in r.stderr and "DIFFERENT value: API_KEY" in r.stderr and "nothing changed" in r.stderr, "import dry run shows new and differing keys")
r = sh(["import", "env", envf, "--to", "demo/development"])
out = r.stdout + r.stderr
check("2 added" in out and "kept the pit's values for: API_KEY" in out and "mk-111" not in out, "import adds new keys, keeps differing ones unless confirmed, never echoes values")
r = sh(["import", "env", envf, "--to", "demo/development"])
check("same value: MAIL_KEY QUOTED" in r.stderr, "re-importing the same file changes nothing")
r = sh(["ls", "demo"])
check("Mail service key." in r.stdout, "comments above a key become its description")
jf = os.path.join(OUT, "conf.json")
open(jf, "w").write(json.dumps({"stripe": {"secret": "sj-1"}, "PORT": 8080}))
r = sh(["import", "env", jf, "--to", "demo/development"])
check("stripe_secret" in r.stderr and "PORT" in r.stderr, "JSON files import, nested keys flattened")

# 21e. scan a project and pull findings in, leaving it untouched
proj = os.path.join(OUT, "proj"); os.makedirs(os.path.join(proj, "src"))
open(os.path.join(proj, ".env"), "w").write("STRIPE_SECRET_KEY=sk_" "test_FAKEFAKEFAKE1234567890abcd\nPORT=3000\n")
open(os.path.join(proj, "src/a.js"), "w").write('const clientSecret = "Qw8eRt5yUi2oPa9sDf";\nconst k = process.env.KEY;\n')
def tree_hash(d):
    h = hashlib.sha256()
    for root, _, files in sorted(os.walk(d)):
        for f in sorted(files):
            fp = os.path.join(root, f); h.update(fp.encode()); h.update(open(fp, "rb").read())
    return h.hexdigest()
before = tree_hash(proj)
r = sh(["scan", proj, "--report"])
check("STRIPE_SECRET_KEY" in r.stdout and "CLIENT_SECRET" in r.stdout and "PORT" not in r.stdout and "sk_test" not in r.stdout and "Qw8e" not in r.stdout, "scan names likely secrets without showing values")
p = spawn(["scan", proj, "--to", "scanned/development"])
p.expect("Copy which"); p.sendline("1")
p.expect("Rename"); p.sendline("1=STRIPE_KEY")
p.expect("Rename"); p.sendline("")
p.expect("create it"); p.sendline("y")
p.expect("create it"); p.sendline("y")
p.expect("1 added"); p.expect("was not changed"); p.expect(pexpect.EOF)
r = sh(["ls", "scanned"])
check("STRIPE_KEY" in r.stdout and "CLIENT_SECRET" not in r.stdout, "scan imports only what was picked, under the chosen name")
check(tree_hash(proj) == before, "scan leaves the project's files exactly as they were")

# 21b. console: hints for a mistyped command, Tab completion (names only)
p = spawn([]); p.expect("console")
p.sendline("veiw"); p.expect("Did you mean"); p.expect("reveal PROJECT/CHANNEL NAME")
check(True, "console explains a mistyped command and how to view a secret")
p.send("rev\t"); p.expect("reveal "); p.sendcontrol("u")
p.send("reveal demo/devel\t"); p.expect("demo/development "); p.send("API_\t"); p.expect("API_KEY "); p.sendcontrol("u")
check(True, "console Tab completes commands, scopes and secret names")
p.sendline("exit"); p.expect(pexpect.EOF)

# 21f. one approval covers a run of changes to the same channel from the same terminal
approved(["settings", "approval_window_secs", "300"])
r = sh(["set", "demo/production", "WIN_A", "--generate", "16"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "with no approval yet, a protected change asks")
approved(["set", "demo/production", "WIN_A", "--generate", "16"])
for n in ("WIN_B", "WIN_C", "WIN_D"):
    sh(["set", "demo/production", n, "--generate", "16"])
check(True, "after one approval, more changes to the same channel go ahead without asking again")
r = sh(["push", "demo/production", "--dry-run"])
check("WIN_D" in r.stdout, "a push preview never asks")
r = sh(["set", "demo", "WIN_E", "--generate", "16"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "the approval does not cover another scope")
r = sh(["reveal", "demo/production", "WIN_A"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "reveals are asked about every time")
r = raw("secret.generate", {"scope": "demo/production", "name": "WIN_AI", "length": 16}, client="mcp")
check(r.get("error", {}).get("code") == "approval_required", "AI clients are asked every time")
r = sh(["log", "--event", "approval.window"])
check("demo/production" in r.stdout, "the approval window is in the audit log")
approved(["settings", "approval_window_secs", "0"])
r = sh(["set", "demo/production", "WIN_F", "--generate", "16"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "approval_window_secs 0 asks every time again")

# 21g. sharing one secret with another vault
HOME3 = os.path.join(SP, "pit-home-3"); shutil.rmtree(HOME3, ignore_errors=True)
env3 = dict(env, PIT_HOME=HOME3)
def sh3(args, stdin=None, ok=True):
    r = subprocess.run([PIT] + args, input=stdin, capture_output=True, env=env3, text=True, timeout=120)
    if ok and r.returncode != 0:
        print("FAILED:", args, r.stdout, r.stderr); sys.exit(1)
    return r
p = pexpect.spawn(PIT, ["init", "--name", "sam", "--no-touch-id"], env=env3, encoding="utf-8", timeout=60)
p.expect("New password: "); p.sendline(PW2); p.expect("Repeat it: "); p.sendline(PW2)
p.expect(r"(PIT-R-[0-9A-Z\-]+)"); c3 = p.match.group(1)
p.expect("type the last group"); p.sendline(c3.split("-")[-2]); p.expect(pexpect.EOF)
sh3(["project", "add", "app", "--channels", "dev"])
sh(["set", "demo/development", "SHARE_ME"], stdin="shared-value-42\n")
def receive_request():
    r = sh3(["receive", "--for", "10m"])
    return re.search(r"PIT-RQ-[0-9A-Z\-]+", r.stdout).group(0)
def send(req, name="SHARE_ME"):
    out = approved(["share", "demo/development", name, "--to", req, "--trust"])
    return re.search(r"PIT-SH-[0-9A-Z\-]+", out).group(0)
req = receive_request()
r = sh(["share", "demo/development", "SHARE_ME", "--to", req], ok=False)
check(r.returncode != 0 and "--trust" in r.stderr and "PIT-ID-" in r.stderr, "sharing with an identity never confirmed asks to compare it first")
r = sh(["share", "demo/development", "SHARE_ME", "--to", req, "--trust"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "sharing a secret always needs approval")
r = raw("share.send", {"scope": "demo/development", "name": "SHARE_ME", "request": req, "trust": True}, client="mcp")
check(r.get("error", {}).get("code") == "refused", "AI clients cannot share secrets")
share = send(req)
check("shared-value-42" not in share, "the share is ciphertext")
r = sh(["contacts"])
check("sam" in r.stdout and "PIT-ID-" in r.stdout, "the confirmed recipient becomes a contact")
r = sh(["receive", share, "--into", "demo/development", "--trust"], ok=False)
check(r.returncode != 0 and "not made for this vault" in r.stderr, "a share opens only in the recipient's vault")
r = sh3(["receive", share, "--into", "app/dev"], ok=False)
check(r.returncode != 0 and "--trust" in r.stderr, "receiving from an unconfirmed sender asks to compare their identity")
r = sh3(["receive", share, "--into", "app/dev", "--trust"])
check("saved" in r.stderr and "window is closed" in r.stderr and "shared-value-42" not in r.stdout + r.stderr, "the recipient saves the share without seeing it")
p = pexpect.spawn(PIT, ["reveal", "app/dev", "SHARE_ME"], env=env3, encoding="utf-8", timeout=60)
p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
check("shared-value-42" in p.before, "the shared value arrives intact")
r = sh3(["receive", share, "--into", "app/dev", "--as", "AGAIN"], ok=False)
check(r.returncode != 0 and "window for this share is closed" in r.stderr, "a share opens once: its window closes when it is saved")
req = receive_request()
share = send(req)
sh3(["receive", "--cancel"])
r = sh3(["receive", share, "--into", "app/dev", "--as", "CANCELLED"], ok=False)
check(r.returncode != 0 and "closed" in r.stderr, "a cancelled window can no longer open its share")
req = receive_request()
share = send(req)
sh3(["lock"])
p = pexpect.spawn(PIT, ["unlock"], env=env3, encoding="utf-8", timeout=60); p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
r = sh3(["receive", share, "--into", "app/dev", "--as", "AFTER_LOCK"], ok=False)
check(r.returncode != 0 and "closed" in r.stderr, "locking the pit closes every receive window for good")
req = receive_request()
share = send(req)
r = sh3(["receive", share, "--into", "app/dev"], ok=False)
check(r.returncode != 0 and "already has a value" in r.stderr, "receiving never silently replaces a value")
r = sh3(["receive", share, "--into", "app/dev", "--as", "SECOND"])
check("saved" in r.stderr, "a known sender needs no identity check, and the window stayed open after the refusal")
r = sh3(["receive", "--list"])
check("no receive windows" in r.stderr, "no window is left open")
r = sh(["log", "--event", "share.send"])
check("SHARE_ME" in r.stdout and "sam" in r.stdout, "every share is in the sender's audit log")
shutdown(HOME3); shutil.rmtree(HOME3, ignore_errors=True)

# 21g2. deploy keys: a server's own key, a deploy destination, `pit run --bundle` with no vault
DK = os.path.join(OUT, "deploy"); os.makedirs(DK)
denv = dict(os.environ, NO_COLOR="1", PIT_HOME=os.path.join(SP, "no-vault-here"),
            XDG_CONFIG_HOME=os.path.join(DK, "cfg"), PIT_DEPLOY_STATE=os.path.join(DK, "seen.json"))
denv.pop("PIT_DEPLOY_KEY", None)
def dsh(args, ok=True, e=None):
    r = subprocess.run([PIT] + args, capture_output=True, env=e or denv, text=True, timeout=120)
    if ok and r.returncode != 0:
        print("FAILED:", args, r.stdout, r.stderr); sys.exit(1)
    return r
r = dsh(["deploy-key", "new"])
did = re.search(r"PIT-ID-[0-9A-Z\-]+", r.stdout).group(0)
keyfile = os.path.join(DK, "cfg", "pit", "deploy.key")
check(os.path.exists(keyfile) and stat.S_IMODE(os.stat(keyfile).st_mode) == 0o600 and not os.path.exists(denv["PIT_HOME"]),
      "deploy-key new writes a 0600 key and needs no vault")
check(dsh(["deploy-key", "show"]).stdout.strip() == did, "deploy-key show prints the same identity")
r = dsh(["deploy-key", "new"], ok=False)
check(r.returncode != 0 and "--force" in r.stderr, "deploy-key new never silently replaces a key")
bundle = os.path.join(DK, "app.pitbundle")
r = sh(["dest", "add", "demo/development", "server", "--kind", "deploy", "--set", f"id={did}", "--set", f"path={bundle}"], ok=False)
check(r.returncode != 0 and "approval required" in r.stderr and did in r.stderr, "adding a deploy destination needs approval and names the identity")
approved(["dest", "add", "demo/development", "server", "--kind", "deploy", "--set", f"id={did}", "--set", f"path={bundle}"])
r = sh(["push", "demo/development", "server", "-y"], ok=False)
check(r.returncode != 0 and "never pushed to before" in r.stderr, "the first push to a deploy identity needs approval")
p = spawn(["push", "demo/development", "server"])
p.expect("first push to deploy identity " + re.escape(did)); p.expect(r"\[y/N\]"); p.sendline("y")
p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF); p.close()
check(p.exitstatus == 0 and os.path.exists(bundle), "after comparing the identity, the push writes the bundle")
raw_bundle = open(bundle).read()
check("rotated-by-tool" not in raw_bundle and stat.S_IMODE(os.stat(bundle).st_mode) == 0o600, "the bundle is ciphertext, written 0600")
shutil.copy(bundle, bundle + ".old")
time.sleep(0.01)
r = sh(["push", "demo/development", "server", "-y"])
check("server → deploy:" in r.stderr, "later pushes to a confirmed deploy identity need no extra step")
r = dsh(["run", "--bundle", bundle, "--print-names"])
check("API_KEY" in r.stdout and "SIGNING_KEY" in r.stdout and "ADMIN_PIN" not in r.stdout and "rotated-by-tool" not in r.stdout,
      "--print-names lists names only, and one-way secrets are not in the bundle")
r = dsh(["run", "--bundle", bundle, "--key", keyfile, "--", "sh", "-c",
         'test "$API_KEY" = rotated-by-tool && test -n "$SESSION" && test -f "$PIT_FILE_SIGNING_KEY" && test "$PIT_CHANNEL" = development && echo present'])
check(r.stdout.strip() == "present" and "rotated-by-tool" not in r.stdout + r.stderr, "run --bundle gives the program the values, with no vault or agent")
kenv = dict(denv, PIT_DEPLOY_KEY=open(keyfile).read().strip(), XDG_CONFIG_HOME=os.path.join(DK, "empty"))
r = dsh(["run", "--bundle", bundle, "--", "sh", "-c", 'test -n "$API_KEY" && test -z "$PIT_DEPLOY_KEY" && echo present'], e=kenv)
check(r.stdout.strip() == "present", "the key can come from PIT_DEPLOY_KEY, which the program does not see")
r = dsh(["run", "--bundle", bundle + ".old", "--", "true"], ok=False)
check(r.returncode != 0 and "older" in r.stderr, "an older bundle is refused once a newer one was used")
dsh(["run", "--bundle", bundle, "--", "true"])
check(True, "the same bundle can be used again (a restart)")
dsh(["deploy-key", "new", "--out", os.path.join(DK, "other.key")])
r = dsh(["run", "--bundle", bundle, "--key", os.path.join(DK, "other.key"), "--", "true"], ok=False)
check(r.returncode != 0 and "not for this key" in r.stderr, "another deploy key cannot open the bundle")
r = sh(["log", "--event", "push"])
check("server" in r.stdout, "deploy pushes are in the audit log")
sh(["dest", "rm", "demo/development", "server"])

# 21g3. team channels: one channel shared with another vault through a shared folder
HOME4 = os.path.join(SP, "pit-home-4"); shutil.rmtree(HOME4, ignore_errors=True)
env4 = dict(env, PIT_HOME=HOME4)
def sh4(args, stdin=None, ok=True):
    r = subprocess.run([PIT] + args, input=stdin, capture_output=True, env=env4, text=True, timeout=120)
    if ok and r.returncode != 0:
        print("FAILED:", args, r.stdout, r.stderr); sys.exit(1)
    return r
def approved4(args):
    p = pexpect.spawn(PIT, args, env=env4, encoding="utf-8", timeout=60)
    if p.expect(["Password: ", pexpect.EOF]) == 0:
        p.sendline(PW2); p.expect(pexpect.EOF)
    p.close()
    if p.exitstatus != 0:
        print("FAILED:", args, p.before); sys.exit(1)
    return p.before
p = pexpect.spawn(PIT, ["init", "--name", "bea", "--no-touch-id"], env=env4, encoding="utf-8", timeout=60)
p.expect("New password: "); p.sendline(PW2); p.expect("Repeat it: "); p.sendline(PW2)
p.expect(r"(PIT-R-[0-9A-Z\-]+)"); c4 = p.match.group(1)
p.expect("type the last group"); p.sendline(c4.split("-")[-2]); p.expect(pexpect.EOF)
approved4(["settings", "approval_window_secs", "0"])
aid = sh(["identity"]).stdout.strip()
bid = sh4(["identity"]).stdout.strip()
TEAM = os.path.join(OUT, "team"); os.makedirs(TEAM)
sh(["channel", "add", "demo/team"])
sh(["set", "demo/team", "TEAM_KEY"], stdin="team-v1\n")
r = sh(["channel", "share", "demo/team", "--to", f"bea={bid}", "--trust"], ok=False)
check(r.returncode != 0 and "approval required" in r.stderr, "sharing a channel always needs approval")
p = spawn(["channel", "share", "demo/team", "--to", f"bea={bid}", "--trust"])
p.expect("Password: "); p.sendline(PW); p.expect("team_target"); p.expect(pexpect.EOF)
check(True, "sharing a channel asks for a team target first")
approved(["settings", "team_target", f"dir:{TEAM}"])
approved4(["settings", "team_target", f"dir:{TEAM}"])
p = spawn(["channel", "share", "demo/team", "--to", bid])
p.expect("Password: "); p.sendline(PW); p.expect("not a confirmed contact"); p.expect(pexpect.EOF)
check(True, "sharing with an identity never confirmed asks to compare it first")
r = raw("channel.share", {"project": "demo", "channel": "team", "to": [f"bea={bid}"], "trust": True}, client="mcp")
check(r.get("error", {}).get("code") == "refused", "AI clients cannot share channels")
out = approved(["channel", "share", "demo/team", "--to", f"bea={bid}", "--trust"])
check("shared with bea" in out and "team:bea" in out, "the channel is shared and sent to the new member")
drops = [f for f in os.listdir(TEAM) if f.endswith(".pitchannel")]
check(len(drops) == 1 and "team-v1" not in open(os.path.join(TEAM, drops[0])).read(), "the team bundle is ciphertext")
r = sh(["channel", "members", "demo/team"])
check("bea" in r.stdout and bid in r.stdout, "channel members lists who receives it")
r = sh(["set", "demo/team", "TEAM_PIN", "-p", "hashed"], stdin="1234\n", ok=False)
check(r.returncode != 0 and "its team (1 member(s))" in r.stderr, "storing a team channel's secret one-way needs confirmation")
r = sh4(["team", "pull"])
check("not a contact yet" in r.stderr and aid in r.stderr, "a bundle from an unconfirmed sender is held back")
r = sh4(["team", "pull", "--accept", "--trust", aid], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "accepting a new team channel needs approval")
out = approved4(["team", "pull", "--accept", "--trust", aid])
check("demo/team from tester (new, read-only)" in out, "the recipient brings the channel in as a read-only mirror")
p = pexpect.spawn(PIT, ["reveal", "demo/team", "TEAM_KEY"], env=env4, encoding="utf-8", timeout=60)
p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
check("team-v1" in p.before, "the mirrored value arrives intact")
r = sh4(["set", "demo/team", "TEAM_KEY"], stdin="mine\n", ok=False)
check(r.returncode != 0 and "read-only" in r.stderr and "tester" in r.stderr, "editing a mirrored channel is refused, naming its owner")
r = sh4(["channel", "members", "demo/team"])
check("read-only copy of tester" in r.stdout, "channel members shows whose channel a mirror is")
shutil.copy(os.path.join(TEAM, drops[0]), os.path.join(OUT, "team-v1.bak"))
sh(["set", "demo/team", "TEAM_KEY"], stdin="team-v2\n")
r = sh(["push", "demo/team", "-y"])
check("team:bea" in r.stderr, "a push of a shared channel goes to its members, even with no destinations")
sh4(["lock"])
p = pexpect.spawn(PIT, ["unlock"], env=env4, encoding="utf-8", timeout=60)
p.expect("Password: "); p.sendline(PW2); p.expect("demo/team from tester updated"); p.expect(pexpect.EOF)
check(True, "unlocking refreshes team channels already accepted")
shutil.copy(os.path.join(OUT, "team-v1.bak"), os.path.join(TEAM, drops[0]))
r = sh4(["team", "pull"])
check("is older" in r.stderr, "an older team bundle is never applied")
p = pexpect.spawn(PIT, ["reveal", "demo/team", "TEAM_KEY"], env=env4, encoding="utf-8", timeout=60)
p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
check("team-v2" in p.before, "the mirror keeps the newer value")
out = approved(["channel", "unshare", "demo/team", "--member", "bea"])
check("pit rotate" in out and not [f for f in os.listdir(TEAM) if f.endswith(".pitchannel")], "unsharing stops sending, removes their bundle and says to rotate")
shutdown(HOME4); shutil.rmtree(HOME4, ignore_errors=True)

# 21h. channels inside channels
r = sh(["channel", "add", "demo/staging/eu/fra"])
check("also created demo/staging, demo/staging/eu" in r.stderr, "adding a deep channel creates the channels above it")
r = sh(["channel", "add", "demo/a/..", ], ok=False)
check(r.returncode != 0, "a channel cannot be named ..")
sh(["set", "demo/staging", "STAGE_KEY"], stdin="from-staging\n")
sh(["set", "demo/staging", "OVR"], stdin="outer\n")
sh(["set", "demo/staging/eu", "OVR"], stdin="inner\n")
sh(["set", "demo/staging/eu/fra", "FRA_KEY"], stdin="from-fra\n")
r = sh(["ls", "demo/staging"])
check(re.search(r"\n\s+/eu\b", r.stdout) and re.search(r"\n\s+/fra\b", r.stdout) and "development" not in r.stdout, "ls shows nested channels as a tree, and filters by subtree")
out = approved(["run", "-c", "demo/staging/eu/fra", "--", "sh", "-c", "echo seen:$STAGE_KEY:$OVR:$FRA_KEY:$API_KEY"])
check("seen:from-staging:inner:from-fra:" in out, "a nested channel sees every channel above it, the nearest value winning")
sh(["channel", "edit", "demo/staging/eu", "--inherit", "false"])
out = approved(["run", "-c", "demo/staging/eu/fra", "--", "sh", "-c", "echo seen:$STAGE_KEY:$OVR:$FRA_KEY"])
check("seen::inner:from-fra" in out, "inheritance stops at a channel that does not inherit")
r = sh(["channel", "add", "demo/production/eu"])
check("(protected)" in r.stderr, "a channel inside a protected channel is protected")
p = spawn(["channel", "edit", "demo/production/eu", "--unprotected"])
p.expect("Password: "); p.sendline(PW); p.expect("inside a protected channel"); p.expect(pexpect.EOF)
check(True, "it cannot be unprotected while its parent is protected")
r = sh(["set", "demo/production/eu", "EU_PROD"], stdin="x\n", ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "changing a nested protected channel needs approval")
sh(["channel", "edit", "demo/staging", "--rename", "stage"])
r = sh(["ls", "demo/stage/eu/fra"])
check("FRA_KEY" in r.stdout, "renaming a channel moves the channels inside it")
r = sh(["channel", "rm", "demo/stage"], ok=False)
check(r.returncode != 0 and "--recursive" in r.stderr, "removing a channel with channels inside asks for --recursive")
p = spawn(["channel", "rm", "demo/stage", "--recursive"])
p.expect(r"\[y/N\]"); p.sendline("y"); p.expect("Password: "); p.sendline(PW); p.expect("deleted, with 2 channel"); p.expect(pexpect.EOF)
r = sh(["ls", "demo"])
check("stage" not in r.stdout and "FRA_KEY" not in r.stdout, "--recursive removes the whole subtree")

# 21i. completion: shells, console hints, names only
sh(["channel", "add", "demo/development/feature-x"])
r = sh(["__complete", "reveal", "demo/dev"])
check("demo/development\t" in r.stdout and "demo/development/\t" in r.stdout, "shell completion offers a channel and the way deeper")
r = sh(["__complete", "reveal", "demo/development", ""])
check("API_KEY\t" in r.stdout and "rotated-by-tool" not in r.stdout, "shell completion lists secret names with hints, never values")
r = sh(["__complete", "set", "demo/development", "X", "--protection", ""])
check(r.stdout.startswith("hashed\t") and "sealed\t" in r.stdout, "flag values complete with descriptions")
r = sh(["__complete", "share", "demo/development", "API_KEY", "--to", ""])
check(r.stdout.strip() == "::files", "file arguments hand over to the shell's file completion")
r = raw("secret.reveal", {"scope": "demo/development", "name": "API_KEY"}, client="complete")
check(r.get("error", {}).get("code") == "refused", "the completion client can only read listings")
for shell in ("zsh", "bash", "fish"):
    check(len(sh(["completions", shell]).stdout) > 100, f"pit completions {shell}")
benv = dict(env, PATH=os.path.dirname(os.path.abspath(PIT)) + ":" + os.environ["PATH"])
r = subprocess.run(["bash", "-c", 'eval "$(pit completions bash)"; COMP_WORDS=(pit reveal demo/development/); COMP_CWORD=2; _pit; printf "%s\\n" "${COMPREPLY[@]}"'], env=benv, capture_output=True, text=True)
check("demo/development/feature-x" in r.stdout, "bash completion works end to end")
if shutil.which("zsh"):
    r = subprocess.run(["zsh", "-n", "-c", sh(["completions", "zsh"]).stdout], capture_output=True, text=True)
    check(r.returncode == 0, "the zsh script parses")
p = spawn([]); p.expect("console")
p.send("reve"); p.expect("Show a secret"); p.sendcontrol("u")
p.send("share "); p.expect("--to"); p.sendcontrol("u")
p.send("reveal demo/development/\t"); p.expect("feature-x"); p.sendcontrol("u")
p.sendline("exit"); p.expect(pexpect.EOF)
check(True, "the console shows hints as you type and completes nested channels")

# 21j. more destinations (ADR-0003): kubernetes through a stand-in kubectl; the API rails
# (AWS, Cloudflare, Netlify, Railway, Render, Supabase) against a stand-in server.
FAKES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fakes")
FAKE_KUBE = os.path.join(OUT, "kube"); os.makedirs(FAKE_KUBE)
real_path = env["PATH"]
def restart_agent(binary, **extra):
    sh(["lock"]); stop_agent()
    for k in ("PIT_TEST_API_BASE",): env.pop(k, None)
    env.update(extra)
    p = pexpect.spawn(binary, ["unlock"], env=env, encoding="utf-8", timeout=60); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
restart_agent(PIT, PATH=FAKES + ":" + real_path, FAKE_KUBE=FAKE_KUBE)
sh(["channel", "add", "demo/rails"])
RV = "rail-value-77"
sh(["set", "demo/rails", "RAIL_TOKEN"], stdin=RV + "\n")
with open(os.path.join(OUT, "rail.bin"), "wb") as f: f.write(b"\x00\xffrail-bin")
sh(["set", "demo/rails", "RAIL_FILE", "--file", os.path.join(OUT, "rail.bin")])
out = approved(["connect", "kubernetes", "--use-cli"])
check("context fake-cluster" in out, "pit connect kubernetes borrows kubectl's current context")
approved(["dest", "add", "demo/rails", "k8s", "--kind", "kubernetes", "--set", "namespace=web", "--set", "name=app-secrets", "--select", "RAIL_TOKEN", "--select", "RAIL_FILE"])
r = sh(["diff", "demo/rails"])
check("not pushed yet: RAIL_TOKEN" in r.stdout, "kubernetes diff: a missing Secret has no keys")
r = sh(["push", "demo/rails", "k8s", "-y"])
check("kubernetes:web/app-secrets" in r.stderr + r.stdout, "push to kubernetes reports the address")
man = json.loads(open(os.path.join(FAKE_KUBE, "stdin.log")).read().strip().splitlines()[-1])
check(man["metadata"] == {"name": "app-secrets", "namespace": "web"} and base64.b64decode(man["data"]["RAIL_TOKEN"]) == RV.encode()
      and base64.b64decode(man["data"]["RAIL_FILE"]) == b"\x00\xffrail-bin", "kubectl reads the Secret manifest on stdin; file secrets go byte-exact")
argv = open(os.path.join(FAKE_KUBE, "argv.log")).read()
check(RV not in argv and base64.b64encode(RV.encode()).decode() not in argv and "--server-side" in argv, "no value reaches kubectl's argv; apply is server-side")
r = sh(["diff", "demo/rails"])
check(re.search(r"k8s[\s\S]*in both: 2", r.stdout) is not None, "kubernetes diff reads the Secret's keys only")
approved(["dest", "edit", "demo/rails", "k8s", "--set", "namespace=Not_Valid"])
r = sh(["push", "demo/rails", "k8s", "-y"], ok=False)
check("namespace `Not_Valid` is not valid" in r.stdout + r.stderr, "kubernetes settings are checked before kubectl runs")
sh(["dest", "rm", "demo/rails", "k8s"])

# The API rails need PIT_TEST_API_BASE, which only e2e builds honour (ADR-0013).
DEBUG_BIN = os.environ.get("PIT_DEBUG_BIN") or PIT
if not os.path.exists(DEBUG_BIN):
    print("SKIP API rails (aws, cloudflare, netlify, railway, render, supabase): no debug build at", DEBUG_BIN, "- run `cargo build`")
else:
    port_file = os.path.join(OUT, "api.port"); api_log = os.path.join(OUT, "api.log")
    srv = subprocess.Popen([sys.executable, "-I", os.path.join(FAKES, "api_server.py"), port_file, api_log])
    for _ in range(50):
        if os.path.exists(port_file) and open(port_file).read(): break
        time.sleep(0.1)
    restart_agent(DEBUG_BIN, PATH=FAKES + ":" + real_path, PIT_TEST_API_BASE="http://127.0.0.1:" + open(port_file).read())
    def reqs():
        return [json.loads(l) for l in open(api_log)] if os.path.exists(api_log) else []
    def connect_token(kind, token, name=None):
        p = spawn(["connect", kind] + (["--name", name] if name else []))
        p.expect("Token: "); p.sendline(token)
        if p.expect(["Password: ", pexpect.EOF]) == 0: p.sendline(PW); p.expect(pexpect.EOF)
        p.close(); return p.exitstatus, p.before
    code, out = connect_token("cloudflare", "wrong-token")
    check(code != 0 and "401" in out, "a token the service refuses is not stored")
    for kind, who in [("cloudflare", "API token (active)"), ("netlify", "me@example.test"), ("railway", "me@example.test"), ("render", "My Team"), ("supabase", "1 project")]:
        code, out = connect_token(kind, "fake-api-token")
        check(code == 0 and who in out, f"pit connect {kind} checks the token with the service")
    code, out = connect_token("aws", "AKIAFAKEFAKEFAKE0001:fake/aws+secret")
    check(code == 0 and "arn:aws:iam::123456789012:user/pit" in out, "pit connect aws: access key checked with STS (signature verified by the stand-in)")
    out = approved(["connect", "aws", "--use-cli", "--name", "aws-cli"])
    check("arn:aws:iam::" in out, "pit connect aws --use-cli borrows the aws CLI's credentials")
    dests = [
        ("cf", "cloudflare", ["account=acc1", "script=worker"]),
        ("nl", "netlify", ["site_id=site1", "context=production"]),
        ("rw", "railway", ["project=p1", "environment=e1", "service=s1"]),
        ("rd", "render", ["service=srv-1"]),
        ("sb", "supabase", ["project=ref1"]),
        ("sm", "aws-secrets", ["region=eu-west-1", "prefix=demo/rails/"]),
        ("smj", "aws-secrets", ["region=eu-west-1", "secret_id=demo-rails"]),
        ("ps", "aws-ssm", ["region=eu-west-1", "path=/demo/rails"]),
    ]
    for name, kind, sets in dests:
        approved(["dest", "add", "demo/rails", name, "--kind", kind, "--select", "RAIL_TOKEN"] + sum([["--set", s] for s in sets], []))
    approved(["dest", "edit", "demo/rails", "ps", "--connection", "aws-cli"])
    open(api_log, "w").close()
    r = sh(["push", "demo/rails", "-y"])
    check(r.stdout.count("1 key(s)") + r.stderr.count("1 key(s)") == len(dests), "push reaches every API destination")
    log = reqs()
    def find(method, path_part, target=None):
        return [q for q in log if q["method"] == method and path_part in q["path"] and (target is None or q["headers"].get("x-amz-target") == target)]
    check(all(RV not in q["path"] and all(RV not in v for v in q["headers"].values()) for q in log), "no value appears in a URL or a header")
    cf = find("PUT", "/client/v4/accounts/acc1/workers/scripts/worker/secrets")
    check(cf and json.loads(cf[0]["body"]) == {"name": "RAIL_TOKEN", "text": RV, "type": "secret_text"}, "cloudflare: PUT secret {name, text, type}")
    nl = find("POST", "/api/v1/accounts/acct1/env?site_id=site1")
    check(find("PATCH", "/api/v1/accounts/acct1/env/RAIL_TOKEN?site_id=site1") and nl and json.loads(nl[0]["body"]) == [{"key": "RAIL_TOKEN", "values": [{"context": "production", "value": RV}]}], "netlify: account looked up from the site; a new variable is created")
    rw = find("POST", "/graphql/v2")
    check(rw and json.loads(rw[0]["body"])["variables"]["input"] == {"projectId": "p1", "environmentId": "e1", "serviceId": "s1", "variables": {"RAIL_TOKEN": RV}} and "variableCollectionUpsert" in json.loads(rw[0]["body"])["query"], "railway: variableCollectionUpsert with values in GraphQL variables")
    rd = find("PUT", "/v1/services/srv-1/env-vars/RAIL_TOKEN")
    check(rd and json.loads(rd[0]["body"]) == {"value": RV}, "render: PUT one variable")
    sb = find("POST", "/v1/projects/ref1/secrets")
    check(sb and json.loads(sb[0]["body"]) == [{"name": "RAIL_TOKEN", "value": RV}], "supabase: POST secrets [{name, value}]")
    check(find("POST", "/", "secretsmanager.PutSecretValue") and json.loads(find("POST", "/", "secretsmanager.CreateSecret")[0]["body"]) == {"Name": "demo/rails/RAIL_TOKEN", "SecretString": RV}, "aws-secrets: a missing secret is created under the prefix")
    smj = [json.loads(q["body"]) for q in find("POST", "/", "secretsmanager.CreateSecret") if "demo-rails" in q["body"]]
    check(smj and json.loads(smj[0]["SecretString"]) == {"RAIL_TOKEN": RV}, "aws-secrets: secret_id holds the channel as one JSON object")
    ps = find("POST", "/", "AmazonSSM.PutParameter")
    check(ps and json.loads(ps[0]["body"]) == {"Name": "/demo/rails/RAIL_TOKEN", "Value": RV, "Type": "SecureString", "Overwrite": True} and ps[0]["headers"].get("x-amz-security-token") == "fake-session", "aws-ssm: SecureString parameter, signed with the aws CLI's session")
    open(api_log, "w").close()
    r = sh(["diff", "demo/rails"])
    log = reqs()
    check(re.search(r"cf[\s\S]*in both: 1", r.stdout) and re.search(r"sb[\s\S]*in both: 1", r.stdout) and re.search(r"sm →[\s\S]*in both: 1", r.stdout) and re.search(r"ps[\s\S]*in both: 1", r.stdout), "diff lists names at cloudflare, supabase, aws-secrets and aws-ssm")
    check(re.search(r"smj[^\n]*\n\s+this kind cannot be listed", r.stdout) and re.search(r"rd[^\n]*\n\s+this kind cannot be listed", r.stdout), "diff does not read a JSON secret or Render's variables (they come with values)")
    check(not any(t in json.dumps(log) for t in ("GetSecretValue", "GetParameter\"", "WithDecryption")), "diff never asks AWS for a value")
    approved(["dest", "add", "demo/rails", "bad", "--kind", "aws-secrets", "--set", "region=eu-west-1", "--set", "prefix=a/", "--set", "secret_id=b"])
    r = sh(["push", "demo/rails", "bad", "-y"], ok=False)
    check(r.returncode != 0 and "exactly one of `secret_id`" in r.stdout + r.stderr, "aws-secrets refuses both secret_id and prefix, before anything is sent")
    for name, _, _ in dests + [("bad", 0, 0)]:
        sh(["dest", "rm", "demo/rails", name])
    srv.terminate(); srv.wait()
restart_agent(PIT, PATH=real_path)
env.pop("FAKE_KUBE", None)

# 21k. rotation reminders and pit rotate (ADR-0004), inventory (ADR-0005), drift since the last push (ADR-0006)
sh(["channel", "add", "demo/rot"])
sh(["set", "demo/rot", "ROT_KEY"], stdin="first-value\n")
sh(["set", "demo/rot", "GEN_KEY", "--generate", "24"])
sh(["set", "demo/rot", "CERT"], stdin="cert-value\n")
os.makedirs(os.path.join(OUT, "rot"))
renv = os.path.join(OUT, "rot", ".env")
approved(["dest", "add", "demo/rot", "renv", "--kind", "dotenv", "--set", f"path={renv}", "--select", "*"])
r = sh(["diff", "demo/rot"])
check("(values compared)" in r.stdout and "no push recorded" in r.stdout and "not pushed yet: ROT_KEY" in r.stdout, "diff says which check it made, before any push")
sh(["push", "demo/rot", "-y"])
r = sh(["diff", "demo/rot"])
check("in both: 4" in r.stdout and "changed since" not in r.stdout and "differs there" not in r.stdout and "last push" in r.stdout, "right after a push, diff finds no drift")

r = sh(["edit", "demo/rot", "ROT_KEY", "--rotate-every", "90"], ok=False)
check(r.returncode != 0 and "90d" in r.stderr, "a rotation period without a unit is refused, with a hint")
r = sh(["edit", "demo/rot", "GEN_KEY", "--rotate-every", "10d"])
check("rotation: every 10d" in r.stderr and "next by" in r.stderr, "edit says when the secret is next due")
sh(["edit", "demo/rot", "ROT_KEY", "--rotate-every", "5d"])
sh(["edit", "demo/rot", "CERT", "--expires", "2020-01-01", "--owner", "ops team", "--used-by", "api,worker", "--url", "https://issuer.example/keys"])
r = sh(["due"])
o = r.stdout
check(all(x in o for x in ("CERT", "ROT_KEY", "GEN_KEY")) and o.index("overdue") < o.index("CERT") < o.index("due within 14d") < o.index("ROT_KEY") < o.index("GEN_KEY"), "pit due lists overdue first, then the soonest")
check(re.search(r"CERT\s+expired\s+2020-01-01", o) is not None, "pit due lists a secret past the expiry its issuer set")
r = sh(["due", "--within", "7d"])
check("ROT_KEY" in r.stdout and "GEN_KEY" not in r.stdout, "pit due --within narrows the window")
r = sh(["status"])
check("1 secret overdue and 2 more due within 14 days" in r.stderr and "pit due" in r.stderr, "pit status adds one line about what is due")
r = sh(["doctor"], ok=False)
check(r.returncode == 1 and "1 secret overdue and 2 more" in r.stderr, "pit doctor reports overdue rotation or expiry as a problem")
r = sh(["ls", "demo/rot"])
check(re.search(r"ROT_KEY\s.*rotate in \dd", r.stdout) and re.search(r"CERT\s.*expired", r.stdout) and "ops team" not in r.stdout, "ls marks what is due, and keeps inventory out of the list")
r = sh(["ls", "demo/rot", "CERT"])
check(all(x in r.stdout for x in ("ops team", "api, worker", "https://issuer.example/keys", "2020-01-01 (expired", "demo/rot → renv (dotenv)")) and "cert-value" not in r.stdout, "ls SCOPE NAME shows owner, users, url, expiry and destinations, never the value")
r = raw("due", {}, client="mcp")
check(r["ok"] and [i["name"] for i in r["data"]["items"]] == ["CERT", "ROT_KEY", "GEN_KEY"] and "first-value" not in json.dumps(r), "AI clients can list what is due (names and dates only)")

# a connection token's rotation reminder, and its age
r = raw("conn.add", {"name": "gh-test", "kind": "github", "mode": "token", "token": "tok", "skip_verify": True, "rotate_every_secs": 30 * 86400}, {"password": PW})
check(r["ok"], "a connection can be made with a rotation period")
sh(["edit", "--connection", "gh-test", "--rotate-every", "3d"])
r = sh(["connections"])
# 3 days from now prints as 3d within the same second, 2d after it.
check(re.search(r"gh-test .*token 0d old · rotate in [23]d", r.stdout) is not None, "pit connections shows the token's age and next rotation" + ("" if "rotate in" in r.stdout else " — got: " + r.stdout))
r = sh(["due"])
check("connection gh-test" in r.stdout, "pit due lists connection tokens")
r = sh(["edit", "--connection", "gh-test", "--owner", "x"], ok=False)
check(r.returncode != 0 and "--rotate-every only" in r.stderr, "editing a connection takes only a rotation period")
approved(["disconnect", "gh-test"])

# pit rotate: a rotate command's output becomes the value; the old one goes to history
r = sh(["edit", "demo/rot", "ROT_KEY", "--rotate-command", "echo rotated-by-command"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "setting a rotate command always needs approval")
approved(["edit", "demo/rot", "ROT_KEY", "--rotate-command", "echo rotated-by-command"])
for op, args in (("secret.rotate", {"scope": "demo/rot", "name": "ROT_KEY"}), ("secret.rotate_command", {"scope": "demo/rot", "name": "ROT_KEY", "command": "true"})):
    r = raw(op, args, client="mcp")
    check(r.get("error", {}).get("code") == "refused", f"{op} is refused to AI clients")
r = raw("secret.info", {"scope": "demo/rot", "name": "ROT_KEY"}, client="mcp")
check(r["ok"] and r["data"]["rotate_command"] == "(set)", "an AI client learns only that a rotate command is set")
p = spawn(["rotate", "demo/rot", "ROT_KEY"])
p.expect("Password: "); p.sendline(PW)
p.expect("rotated"); p.expect(r"Push the new value to demo/rot \(renv\) now\?"); p.sendline("n")
p.expect("still has the old value"); p.expect(pexpect.EOF)
out = approved(["reveal", "demo/rot", "ROT_KEY"])
check("rotated-by-command" in out, "pit rotate stores what the rotate command printed, less the newline")
r = sh(["ls", "demo/rot", "ROT_KEY"])
check("2 version(s)" in r.stdout and "runs: echo rotated-by-command" in r.stdout, "the old value is kept in history; the detail view shows the command")
r = sh(["diff", "demo/rot"])
check("changed since last push: ROT_KEY" in r.stdout and "differs there:  ROT_KEY" in r.stdout, "diff marks a value changed since the last push, and the file still holding the old one")
before = open(renv).read()
p = spawn(["rotate", "demo/rot", "GEN_KEY", "--push"]); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF); p.close()
check(p.exitstatus == 0, "pit rotate --push rotates and pushes")
after = open(renv).read()
gen = re.search(r"^GEN_KEY=(.*)$", after, re.M).group(1)
check(gen not in before and re.fullmatch(r"[A-Za-z0-9_-]{24}", gen) and "ROT_KEY=rotated-by-command" in after, "without a command, rotate generates base64url at the old length")
r = sh(["diff", "demo/rot"])
check("changed since" not in r.stdout and "differs there" not in r.stdout, "after pushing, no drift is left")
open(renv, "w").write(after.replace("rotated-by-command", "edited-by-hand"))
r = sh(["diff", "demo/rot"])
check("differs there:  ROT_KEY" in r.stdout and "changed since" not in r.stdout, "diff finds a value edited by hand in the dotenv file")
r = raw("remote", {"project": "demo", "channel": "rot"}, client="mcp")
check(r["ok"] and r["data"]["destinations"][0]["differs_there"] == ["ROT_KEY"] and "edited-by-hand" not in json.dumps(r) and "rotated-by-command" not in json.dumps(r), "the diff op returns names and labels, never values")

# 21l. one secret's earlier values (ADR-0001)
sh(["project", "add", "ver", "--channels", "dev"])
for v in ("v1-aaaa", "v2-bbbbbb", "v3-cc", "v4-dddddddd"):
    sh(["set", "ver/dev", "ROLL"], stdin=v + "\n")
def versions(*args):
    rows = {}
    for line in sh(["versions"] + list(args)).stdout.splitlines()[1:]:
        f = line.split()
        if f: rows[f[0]] = f
    return rows
before = versions("ver/dev", "ROLL")
check([before[k][4] for k in ("current", "1", "2", "3")] == ["11", "5", "9", "7"] and all(before[k][5] == "sealed" for k in before), "versions lists the current value and each earlier one, newest first, by length and fingerprint")
check(not any(v in sh(["versions", "ver/dev", "ROLL"]).stdout for v in ("v1-aaaa", "v4-dddddddd")), "versions shows no values")
r = sh(["rollback", "ver/dev", "ROLL", "--to", "3"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "rollback --to asks for approval")
r = raw("secret.rollback", {"scope": "ver/dev", "name": "ROLL", "to": 3}, client="mcp")
check(r.get("error", {}).get("code") == "refused", "rollback is refused to AI clients")
approved(["rollback", "ver/dev", "ROLL", "--to", "3"])
after = versions("ver/dev", "ROLL")
check([after[k][1] for k in ("current", "1", "2", "3")] == [before[k][1] for k in ("3", "current", "1", "2")], "rollback --to 3: version 3 is current, the replaced value is version 1, nothing else moves")
r = sh(["log", "--event", "secret.rollback", "-n", "1"])
check(before["3"][1] in r.stdout and before["current"][1] in r.stdout, "the audit entry records the new and the old fingerprint")
p = spawn(["rollback", "ver/dev", "ROLL", "--to", "9"]); p.expect("Password: "); p.sendline(PW)
check(p.expect(["1 to 3", pexpect.EOF]) == 0, "rolling back to a version that does not exist says which ones do")
p.expect(pexpect.EOF)
r = sh(["reveal", "ver/dev", "ROLL", "--version", "2"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr and "v3-cc" not in r.stdout, "reveal --version asks for approval")
check("v3-cc" in approved(["reveal", "ver/dev", "ROLL", "--version", "2"]), "reveal --version shows that earlier value once approved")
r = raw("secret.reveal", {"scope": "ver/dev", "name": "ROLL", "version": 2}, client="mcp")
check(r.get("error", {}).get("code") == "refused", "reveal --version is refused to AI clients")
r = sh(["log", "--event", "reveal", "-n", "1"])
check('"version":2' in r.stdout and after["2"][1] in r.stdout, "the reveal's audit entry names the version and its fingerprint")
r = raw("secret.versions", {"scope": "ver/dev", "name": "ROLL"}, client="mcp")
check(r.get("ok") and len(r["data"]["versions"]) == 4 and "v1-aaaa" not in json.dumps(r), "AI clients may list versions; no values in it")
sh(["set", "ver/dev", "PIN", "-p", "hashed"], stdin="1111\n")
sh(["set", "ver/dev", "PIN"], stdin="2222\n")
check(versions("ver/dev", "PIN")["1"][5] == "one-way", "versions says how each value is stored")
p = spawn(["reveal", "ver/dev", "PIN", "--version", "1"])
if p.expect(["Password: ", "one-way"]) == 0:
    p.sendline(PW); p.expect("one-way")
p.expect(pexpect.EOF); p.close()
check(p.exitstatus != 0 and "1111" not in p.before, "a one-way earlier value cannot be revealed")

# 21m. a connection's earlier tokens (ADR-0002), with a stand-in flyctl
FAKE_FLY_LOG = os.path.join(OUT, "fly-pushes.log")
stop_agent()
real_path = env["PATH"]
env["PATH"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fakes") + ":" + real_path
env["FAKE_FLY_LOG"] = FAKE_FLY_LOG
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
def connect(token):
    p = spawn(["connect", "fly", "--name", "flyc"]); p.expect("Token: "); p.sendline(token)
    p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
def pushed_with():
    sh(["push", "ver/dev", "flyd", "-y"])
    return open(FAKE_FLY_LOG).read().split()[-1]
connect("tok-alpha"); connect("tok-beta")
rows = versions("--connection", "flyc")
check(rows["current"][-1] == "beta@fly.test" and rows["1"][-1] == "alpha@fly.test" and "2" not in rows, "replacing a token keeps the old one, with the account it verified as")
check("tok-" not in sh(["versions", "--connection", "flyc"]).stdout, "connection versions show no tokens")
approved(["dest", "add", "ver/dev", "flyd", "--kind", "fly", "--set", "app=ver-app", "--connection", "flyc"])
check(pushed_with() == "beta", "a push uses the current token")
r = sh(["rollback", "--connection", "flyc"], ok=False)
check(r.returncode != 0 and "approval" in r.stderr, "rolling back a token asks for approval")
r = raw("conn.rollback", {"name": "flyc", "skip_verify": True}, client="mcp")
check(r.get("error", {}).get("code") == "refused", "rolling back a token is refused to AI clients")
r = raw("conn.versions", {"name": "flyc"}, client="mcp")
check(r.get("ok") and len(r["data"]["versions"]) == 2, "AI clients may list a connection's tokens (fingerprints only)")
check("alpha@fly.test" in approved(["rollback", "--connection", "flyc"]), "rollback checks the earlier token with the service")
check(pushed_with() == "alpha", "after rollback the push uses the earlier token")
r = sh(["log", "--event", "conn.rollback", "-n", "1"])
check(rows["1"][1] in r.stdout and rows["current"][1] in r.stdout, "the token rollback is audited with both fingerprints")
p = spawn(["connect", "fly", "--name", "flyc", "--use-cli"]); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)
rows = versions("--connection", "flyc")
check(rows["1"][-1] == "alpha@fly.test" and rows["2"][-1] == "beta@fly.test", "moving to the CLI's sign-in keeps the earlier tokens")
out = approved(["rollback", "--connection", "flyc", "--to", "2", "--skip-verify"])
check("not checked" in out and pushed_with() == "beta", "rollback --to 2 --skip-verify puts that token back in use")
sh(["dest", "rm", "ver/dev", "flyd"])
approved(["disconnect", "flyc"])
connect("tok-gamma")
rows = versions("--connection", "flyc")
check(list(rows) == ["current"], "disconnect removes the earlier tokens with the connection")
approved(["disconnect", "flyc"])
stop_agent()
env["PATH"] = real_path; del env["FAKE_FLY_LOG"]
p = spawn(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect(pexpect.EOF)

# 21n. rekey (ADR-0011): a new vault key; every value, earlier value, generation, factor and
# fingerprint survives, and a crash before or after the switch leaves one whole vault.
HOMER = os.path.join(SP, "pit-home-rekey"); shutil.rmtree(HOMER, ignore_errors=True)
envr = dict(env, PIT_HOME=HOMER)
def shr(args, stdin=None, ok=True, e=None):
    r = subprocess.run([PIT] + args, input=stdin, capture_output=True, env=e or envr, text=True, timeout=120)
    if ok and r.returncode != 0:
        print("FAILED:", args, r.stdout, r.stderr); sys.exit(1)
    return r
def spr(args, e=None):
    return pexpect.spawn(PIT, args, env=e or envr, encoding="utf-8", timeout=90)
def approvedr(args, pw):
    p = spr(args)
    if p.expect(["Password: ", pexpect.EOF]) == 0:
        p.sendline(pw); p.expect(pexpect.EOF)
    p.close()
    if p.exitstatus != 0:
        print("FAILED:", args, p.before); sys.exit(1)
    return p.before
def rawr(op, args, auth=None):
    c = _s.socket(_s.AF_UNIX); c.connect(SOCK(HOMER))
    c.sendall((json.dumps({"op": op, "args": args, "auth": auth, "client": "cli"}) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = c.recv(65536)
        if not chunk: break
        data += chunk
    return json.loads(data)
def reveal_r(name, pw):
    return approvedr(["reveal", "rk/dev", name], pw)
def rekey(pw, rcode, e=None):
    p = spr(["rekey"], e); p.expect("Password: "); p.sendline(pw)
    p.expect(r"Recovery code \(Enter for a new one\): "); p.sendline(rcode)
    return p
p = spr(["init", "--name", "rk", "--no-touch-id"])
p.expect("New password: "); p.sendline(PW); p.expect("Repeat it: "); p.sendline(PW)
p.expect(r"(PIT-R-[0-9A-Z\-]+)"); rcode = p.match.group(1)
p.expect("type the last group"); p.sendline(rcode.split("-")[-2]); p.expect(pexpect.EOF)
approvedr(["settings", "approval_window_secs", "0"], PW)
shr(["project", "add", "rk", "--channels", "dev"])
shr(["set", "rk/dev", "TOKEN"], stdin="first-value\n")
shr(["set", "rk/dev", "TOKEN"], stdin="second-value\n")
shr(["set", "rk/dev", "PIN", "-p", "hashed"], stdin="1234\n")
shr(["set", "rk/dev", "URL", "-p", "plain"], stdin="https://rk.test\n")
r = rawr("conn.add", {"name": "flyrk", "kind": "fly", "token": "fly-token-rk", "skip_verify": True}, {"password": PW})
check(r["ok"], "a connection token is stored before the rekey")
gen_before = int(re.search(r"current generation (\d+)", shr(["history"]).stdout).group(1))
listing = shr(["ls"]).stdout
hdr_before = json.load(open(os.path.join(HOMER, "vault/header.json")))
r = shr(["rekey"], ok=False)
check(r.returncode != 0 and "terminal" in r.stderr, "rekey without a terminal is refused")
c = _s.socket(_s.AF_UNIX); c.connect(SOCK(HOMER))
c.sendall((json.dumps({"op": "rekey", "args": {}, "auth": {"password": PW}, "client": "mcp"}) + "\n").encode())
ai = json.loads(c.recv(65536))
check((ai.get("error") or {}).get("code") == "refused", "an AI client cannot rekey")
p = rekey("wrong wrong wrong wrong", rcode); p.expect("denied"); p.expect(pexpect.EOF)
check(json.load(open(os.path.join(HOMER, "vault/header.json"))) == hdr_before, "a wrong password changes nothing")
time.sleep(1)
p = rekey(PW, rcode)
for step in ["checked your password", "checked your recovery code", "re-encrypted 3 sealed values", "earlier generation",
             "re-encrypted the audit log", "wrapped the new key for: password, recovery code", "switched to the new key"]:
    p.expect(step)
p.expect("snapshots taken before now"); p.expect(pexpect.EOF); p.close()
check(p.exitstatus == 0, "pit rekey prints each step and finishes")
hdr = json.load(open(os.path.join(HOMER, "vault/header.json")))
check(hdr["vault_id"] == hdr_before["vault_id"] and all(a["wrapped"] != b["wrapped"] for a in hdr["slots"] for b in hdr_before["slots"]), "every key slot is rewrapped; the vault id stays")
check(not os.path.exists(os.path.join(HOMER, "vault/rekey")), "no staging folder is left behind")
check(shr(["ls"]).stdout == listing, "after a rekey the listing and every fingerprint are unchanged")
check("second-value" in reveal_r("TOKEN", PW), "a sealed value reveals after the rekey")
check("match" in shr(["verify", "rk/dev", "PIN"], stdin="1234\n").stderr, "a one-way value still verifies")
approvedr(["rollback", "rk/dev", "TOKEN"], PW)
check("first-value" in reveal_r("TOKEN", PW), "an earlier value (sealed under the old key) rolls back after the rekey")
approvedr(["history", "--restore", str(gen_before)], PW)
check("second-value" in reveal_r("TOKEN", PW), "a generation saved before the rekey restores and opens")
r = rawr("bundle.export", {"projects": ["rk"], "passphrase": PW2, "connections": True}, {"password": PW})
check(r["ok"] and r["data"]["bundle_b64"], "the connection token opens after the rekey")
r = shr(["log"])
check("ALTERED" not in r.stderr and "rekey" in r.stdout, "the re-encrypted audit log verifies and records the rekey")
shr(["lock"])
p = spr(["unlock"]); p.expect("Password: "); p.sendline(PW); p.expect("unlocked"); p.expect(pexpect.EOF)
check(True, "the password unlocks the rekeyed vault")
# With an authenticator enrolled, rekey asks for a code too. Leaving the recovery code empty
# issues a new one; the old one stops working.
p = spr(["mfa", "totp"]); p.expect(r"enter this key by hand: ([A-Z2-7]+)"); sec_r = p.match.group(1)
p.expect("Code shown in the app: "); p.sendline(totp(sec_r))
p.expect("Password: "); p.sendline(PW); p.expect("authenticator enrolled"); p.expect(pexpect.EOF)
time.sleep(31)
p = rekey(PW, ""); p.expect("Authenticator code: "); p.sendline(totp(sec_r)); p.expect("checked your second factor")
p.expect("a NEW recovery code"); p.expect(r"(PIT-R-[0-9A-Z\-]+)"); rcode2 = p.match.group(1)
p.expect("Press Enter"); p.sendline(""); p.expect(pexpect.EOF)
check(True, "rekey asks for the authenticator code when one is enrolled")
p = spr(["mfa", "totp-off"]); p.expect("Authenticator code or password: "); p.sendline(PW); p.expect("authenticator removed"); p.expect(pexpect.EOF)
shr(["lock"])
p = spr(["recover"]); p.expect("Code: "); p.sendline(rcode); p.expect("denied"); p.expect(pexpect.EOF)
time.sleep(1)
p = spr(["recover"]); p.expect("Code: "); p.sendline(rcode2)
p.expect("New password: "); p.sendline(PW2); p.expect("Repeat it: "); p.sendline(PW2); p.expect("password replaced"); p.expect(pexpect.EOF)
check(True, "without the old recovery code a new one is issued, and it opens the vault")
# A crash before the switch leaves the old vault; a crash after it is finished on the next open.
listing = shr(["ls"]).stdout
shr(["lock"]); shutdown(HOMER); time.sleep(1)
hdr_before = json.load(open(os.path.join(HOMER, "vault/header.json")))
p = spr(["unlock"], dict(envr, PIT_TEST_FAULT="rekey-before-commit")); p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
p = rekey(PW2, rcode2, dict(envr, PIT_TEST_FAULT="rekey-before-commit")); p.expect(pexpect.EOF); p.close()
check(p.exitstatus != 0 and json.load(open(os.path.join(HOMER, "vault/header.json"))) == hdr_before, "a crash before the switch leaves the old vault in place")
time.sleep(1)
p = spr(["unlock"]); p.expect("Password: "); p.sendline(PW2); p.expect("unlocked"); p.expect(pexpect.EOF)
check(shr(["ls"]).stdout == listing and "second-value" in reveal_r("TOKEN", PW2), "the old vault opens after a crash before the switch")
shr(["lock"]); shutdown(HOMER); time.sleep(1)
p = spr(["unlock"], dict(envr, PIT_TEST_FAULT="rekey-after-commit")); p.expect("Password: "); p.sendline(PW2); p.expect(pexpect.EOF)
p = rekey(PW2, rcode2, dict(envr, PIT_TEST_FAULT="rekey-after-commit")); p.expect(pexpect.EOF); p.close()
check(p.exitstatus != 0 and os.path.exists(os.path.join(HOMER, "vault/rekey/plan.json")), "a crash right after the switch leaves a committed plan")
time.sleep(1)
p = spr(["unlock"]); p.expect("Password: "); p.sendline(PW2); p.expect("unlocked"); p.expect(pexpect.EOF)
check(not os.path.exists(os.path.join(HOMER, "vault/rekey")) and json.load(open(os.path.join(HOMER, "vault/header.json"))) != hdr_before, "the next open finishes the switch")
check(shr(["ls"]).stdout == listing and "second-value" in reveal_r("TOKEN", PW2), "the finished vault opens with every value")
check("ALTERED" not in shr(["log"]).stderr, "the audit log verifies after a finished switch")
shr(["lock"])
p = spr(["recover"]); p.expect("Code: "); p.sendline(rcode2)
p.expect("New password: "); p.sendline(PW); p.expect("Repeat it: "); p.sendline(PW); p.expect("password replaced"); p.expect(pexpect.EOF)
check(True, "the recovery code opens the vault after a finished switch")
shr(["lock"]); shutdown(HOMER); shutil.rmtree(HOMER, ignore_errors=True)

# 21o. a second machine follows this vault through a backup folder (ADR-0008)
HOME4 = os.path.join(SP, "pit-home-4"); shutil.rmtree(HOME4, ignore_errors=True)
env4 = dict(env, PIT_HOME=HOME4)
def sh4(args, stdin=None, ok=True):
    r = subprocess.run([PIT] + args, input=stdin, capture_output=True, env=env4, text=True, timeout=120)
    if ok and r.returncode != 0:
        print("FAILED:", args, r.stdout, r.stderr); sys.exit(1)
    return r
sh(["set", "demo/development", "FOLLOW_A"], stdin="a-1\n")
sh(["backup", "sync"])
r = sh4(["follow", "dir:" + NAS])
check("following dir:" in r.stderr and "read-only" in r.stderr, "pit follow restores the newest backup on a second machine")
r = sh4(["status"])
check(re.search(r"following dir:\S+, updated \d{4}-", r.stdout) is not None, "status says what the vault follows and when it was updated")
p = pexpect.spawn(PIT, ["unlock"], env=env4, encoding="utf-8", timeout=60); p.expect("Password: "); p.sendline(PW); p.expect("unlocked"); p.expect(pexpect.EOF)
check("FOLLOW_A" in sh4(["ls", "demo"]).stdout, "the follower opens with the main machine's password and holds its secrets")
sh(["set", "demo/development", "FOLLOW_B"], stdin="b-2\n")
sh(["backup", "sync"])
r = sh4(["follow", "--now"])
check("updated to generation" in r.stderr or "up to date" in r.stderr, "pit follow --now checks the target")
check("FOLLOW_B" in sh4(["ls", "demo"]).stdout, "the follower sees a change made on the main machine, without unlocking again")
r = sh4(["follow", "--now"])
check("up to date" in r.stderr, "a second check finds nothing newer")
r = sh4(["set", "demo/development", "LOCAL_ONLY"], stdin="x\n", ok=False)
check(r.returncode != 0 and "read-only" in r.stderr and "pit follow --off" in r.stderr, "a following vault refuses changes, and says how to make them")
r = sh4(["settings", "idle_secs", "600"], ok=False)
check(r.returncode != 0 and "read-only" in r.stderr, "settings are read-only too")
newest = sorted(n for n in os.listdir(NAS) if n.endswith(".pitvault"))
oldest = min(newest, key=lambda n: os.path.getmtime(os.path.join(NAS, n)))
fake = re.sub(r"-g\d+\.pitvault$", "-g999999.pitvault", re.sub(r"-\d{8}-\d{6}-", "-29991231-235959-", oldest))
shutil.copy(os.path.join(NAS, oldest), os.path.join(NAS, fake))
r = sh4(["follow", "--now"], ok=False)
check(r.returncode != 0 and "older than generation" in r.stderr, "an older snapshot is never applied, whatever its name says")
os.remove(os.path.join(NAS, fake))
check("FOLLOW_B" in sh4(["ls", "demo"]).stdout, "the refused snapshot left the vault as it was")
p = pexpect.spawn(PIT, ["follow", "--off"], env=env4, encoding="utf-8", timeout=60); p.expect("Password: "); p.sendline(PW); p.expect("independent"); p.expect(pexpect.EOF)
sh4(["set", "demo/development", "LOCAL_ONLY"], stdin="x\n")
check("LOCAL_ONLY" in sh4(["ls", "demo"]).stdout and "following" not in sh4(["status"]).stdout, "after pit follow --off the vault takes changes again")
shutdown(HOME4); shutil.rmtree(HOME4, ignore_errors=True)

# 22. destroy
p = spawn(["emergency", "destroy"]); p.expect(r"Type (DESTROY [0-9a-f]+)"); phrase = p.match.group(1); p.sendline(phrase); p.expect("vault is gone"); p.expect(pexpect.EOF)
check(not os.path.exists(os.path.join(HOME, "vault/header.json")), "destroy removes the vault")
shutdown(HOME)
if not os.environ.get("PIT_E2E_DIR"):
    shutil.rmtree(SP, ignore_errors=True)
print("\nALL E2E CHECKS PASSED")
