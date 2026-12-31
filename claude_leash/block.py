"""`leash block`: blocks tracking servers in /etc/hosts, and refuses the main servers that Claude needs.
Every line it adds ends in a tag, so undo removes those lines and leaves yours alone."""
import json, os, re, socket, subprocess, tempfile, time
from pathlib import Path
from .common import OUT
HOSTS = Path("/etc/hosts")
TAG = "# claude-leash"
SINK = {"0.0.0.0", "::", "127.0.0.1", "::1"}
BLOCK = {
    "s-cdn.anthropic.com": "Sift",
    "hexagon-analytics.com": "Sift, default address in its script",
    "a-api.anthropic.com": "Segment, older app versions",
    "a-cdn.anthropic.com": "Segment, older app versions",
    "browser-intake-datadoghq.com": "Datadog",
    "browser-intake-us3-datadoghq.com": "Datadog",
    "browser-intake-us5-datadoghq.com": "Datadog",
    "browser-intake-ap1-datadoghq.com": "Datadog",
    "browser-intake-ap2-datadoghq.com": "Datadog",
    "browser-intake-datadoghq.eu": "Datadog",
    "browser-intake-ddog-gov.com": "Datadog",
}
META = {"connect.facebook.net": "Meta, optional"}   # this script sets the _fbp cookie. You have to ask for this block, because other websites use the script too
GROUPS = {"": (BLOCK, TAG), "meta": (META, TAG + "-meta"), "found": ({}, TAG + "-found")}   # found: servers from the watch that you added yourself
WATCH = OUT / "watch-state.json"
NAME = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+")
NEVER = re.compile(r"^(claude\.(ai|com)|(api|console|platform|assets-proxy|mcp-proxy)\.anthropic\.com|(downloads|assets|platform|bridge)\.claude\w*\.\w+|challenges\.cloudflare\.com|(.*\.)?hcaptcha\.com)$")

def entries(text):
    """Read a hosts file: which addresses does each name point to?"""
    found = {}
    for line in text.splitlines():
        ip, *names = line.split("#")[0].split() or [""]
        for n in names: found.setdefault(n.lower().rstrip("."), set()).add(ip)
    return found
def missing(text, group="", only=None):
    """The lines that still have to be added. If you already point a name to a real address, stop and let you decide."""
    names, tag = GROUPS[group]; names = only or names; have, add = entries(text), []
    for h in names:
        if NEVER.match(h): raise SystemExit(f"Refused: Claude needs {h}.")
        if have.get(h, set()) - SINK: raise SystemExit(f"{HOSTS} sends {h} to another address. Check that line by hand. Nothing changed.")
        v4, v6 = have.get(h, set()) & {"0.0.0.0", "127.0.0.1"}, have.get(h, set()) & {"::", "::1"}
        if not v4: add.append(f"0.0.0.0 {h} {tag}")
        if not v6: add.append(f":: {h} {tag}")
    return add
def with_block(text, group="", only=None):
    add = missing(text, group, only)
    return text if not add else text + ("" if text.endswith("\n") or not text else "\n") + "\n".join(add) + "\n"
def without_block(text, group=""):
    return "".join(l for l in text.splitlines(keepends=True) if not l.rstrip().endswith(GROUPS[group][1]))
def resolves(h):
    """Test one block. "no address" means that you are offline or that the name no longer exists."""
    try: return "blocked" if {x[4][0] for x in socket.getaddrinfo(h, 443)} <= SINK else "OPEN"
    except OSError: return "no address"
def added(text):
    """The servers you blocked with `leash block add`."""
    return {h: "found by the watch" for h in entries("\n".join(l.split("#")[0] for l in text.splitlines() if l.rstrip().endswith(GROUPS["found"][1])))}
def status():
    for h, who in {**BLOCK, **META, **added(HOSTS.read_text())}.items(): print(f"{resolves(h):10} | {h} | {who}")
def write(new, old):
    if new == old: return print("Nothing to change.")
    backup = f"/etc/hosts.claude-leash-{time.strftime('%Y%m%d-%H%M%S')}"
    fd, tmp = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "w") as f: f.write(new)
        subprocess.run(["sudo", "/bin/cp", "-p", str(HOSTS), backup], check=True)
        if HOSTS.read_text() != old: raise SystemExit("The hosts file changed at the same time. Nothing changed. Try again.")
        subprocess.run(["sudo", "/bin/cp", tmp, str(HOSTS)], check=True)   # copying over the file keeps its owner and permissions
    finally: os.unlink(tmp)
    if HOSTS.read_text() != new: raise SystemExit(f"The result is not as expected. Restore it: sudo cp {backup} {HOSTS}")
    subprocess.run(["sudo", "/usr/bin/dscacheutil", "-flushcache"]); subprocess.run(["sudo", "/usr/bin/killall", "-HUP", "mDNSResponder"])
    print(f"Done. Backup: {backup}\nQuit Claude with Cmd+Q and open it again."); time.sleep(1); status()
def forget(names):
    """You removed this block on purpose, so the watch shouldn't warn about it."""
    try: st = json.loads(WATCH.read_text())
    except (OSError, ValueError): return
    st["was_blocked"] = [h for h in st.get("was_blocked", []) if h not in names]; WATCH.write_text(json.dumps(st))
def user_only():
    if os.geteuid() == 0: raise SystemExit("Run this as your normal user, without sudo.")
def apply(group=""):
    user_only(); old = HOSTS.read_text(); write(with_block(old, group), old)
def undo(group=""):
    user_only(); old = HOSTS.read_text(); write(without_block(old, group), old); forget(GROUPS[group][0])
def add(host):
    """Block one server that the watch found. Other names are refused, so a typo can't block the wrong server."""
    user_only(); host = host.lower().rstrip(".")
    try: found = json.loads(WATCH.read_text()).get("suspects", [])
    except (OSError, ValueError): found = []
    if host not in found or not NAME.fullmatch(host): raise SystemExit(f"The watch has not found {host}. Found: {', '.join(found) or 'none'}. Nothing changed.")
    old = HOSTS.read_text(); write(with_block(old, "found", [host]), old)
