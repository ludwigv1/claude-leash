"""Block tracking-only servers in /etc/hosts. It never blocks a server that Claude needs.
Each line that it adds ends in a tag, so undo finds exactly those lines and no others."""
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
META = {"connect.facebook.net": "Meta, optional"}   # its script writes the _fbp cookie; not in the normal group, because other sites use it too
GROUPS = {"": (BLOCK, TAG), "meta": (META, TAG + "-meta"), "found": ({}, TAG + "-found")}   # found: servers that the watch discovered, added one by one
WATCH = OUT / "watch-state.json"
NAME = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+")
NEVER = re.compile(r"^(claude\.(ai|com)|(api|console|platform|assets-proxy|mcp-proxy)\.anthropic\.com|(downloads|assets|platform|bridge)\.claude\w*\.\w+|challenges\.cloudflare\.com|(.*\.)?hcaptcha\.com)$")

def entries(text):
    """Map each name in a hosts file to the addresses it gets."""
    found = {}
    for line in text.splitlines():
        ip, *names = line.split("#")[0].split() or [""]
        for n in names: found.setdefault(n.lower().rstrip("."), set()).add(ip)
    return found
def missing(text, group="", only=None):
    """Lines to add. A name that already points to a real address is a conflict: stop, do not guess."""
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
    """blocked, OPEN, or no address (offline, or the name does not exist)."""
    try: return "blocked" if {x[4][0] for x in socket.getaddrinfo(h, 443)} <= SINK else "OPEN"
    except OSError: return "no address"
def added(text):
    """Servers that `block add` put in the hosts file."""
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
        subprocess.run(["sudo", "/bin/cp", tmp, str(HOSTS)], check=True)   # cp onto the file keeps its owner and rights
    finally: os.unlink(tmp)
    if HOSTS.read_text() != new: raise SystemExit(f"The result is not as expected. Restore it: sudo cp {backup} {HOSTS}")
    subprocess.run(["sudo", "/usr/bin/dscacheutil", "-flushcache"]); subprocess.run(["sudo", "/usr/bin/killall", "-HUP", "mDNSResponder"])
    print(f"Done. Backup: {backup}\nQuit Claude with Cmd+Q and open it again."); time.sleep(1); status()
def forget(names):
    """Tell watch.py that you removed a block on purpose, so that it does not warn."""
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
    """Block one server that the watch found. Any other name is refused, so a typing error cannot block a wrong server."""
    user_only(); host = host.lower().rstrip(".")
    try: found = json.loads(WATCH.read_text()).get("suspects", [])
    except (OSError, ValueError): found = []
    if host not in found or not NAME.fullmatch(host): raise SystemExit(f"The watch has not found {host}. Found: {', '.join(found) or 'none'}. Nothing changed.")
    old = HOSTS.read_text(); write(with_block(old, "found", [host]), old)
