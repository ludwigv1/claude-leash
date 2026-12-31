"""Warn if the Sift block stops working, Sift moves to another address, or the removed device check returns. It never edits /etc/hosts: a warning names the command that blocks the server, and you run it."""
import json, shutil, socket, sys, time
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qs
from . import trackers
from .common import *
from .block import BLOCK, META, NAME, NEVER
LABEL = "local.claude-sift-watch"
PLIST = HOME / f"Library/LaunchAgents/{LABEL}.plist"
STATE = OUT / "watch-state.json"
KNOWN = "s-cdn.anthropic.com"
COMMAND = Path(__file__).resolve().parents[1] / "leash"
DEVICE = re.compile(rb"device_check_token|umber[-_ ]?finch|glistening[-_ ]?summit", re.I)   # absent from app 20.12914.0
def blocked(h):
    """True, False, or None if the name has no address (offline or removed)."""
    try: return {x[4][0] for x in socket.getaddrinfo(h, 443)} <= {"0.0.0.0", "::", "127.0.0.1", "::1"}
    except OSError: return None
def notify(text):
    """With terminal-notifier, a click opens watch.log. macOS's own osascript cannot do that, so it is the fallback."""
    tn = shutil.which("terminal-notifier", path="/opt/homebrew/bin:/usr/local/bin")   # background jobs do not know the Homebrew folder
    if tn: run(tn, "-title", "Claude tracking check", "-message", text, "-open", (OUT / "watch.log").as_uri())
    else: run("osascript", "-e", "on run a", "-e", 'display notification (item 1 of a) with title "Claude tracking check"', "-e", "end run", text)
def compare(names, aliases, lists):
    """Map each name to its tracker labels. A name can be an alias for a tracker's own server, as with Sift, so the alias counts too."""
    found = {}
    for h in names:
        label = trackers.match(h, lists)
        for a in aliases.get(h, []):
            if not label and trackers.match(a, lists): label = f"{trackers.match(a, lists)}, as {a}"
        if label: found[h] = label
    return found
def check():
    OUT.mkdir(parents=True, exist_ok=True)
    st = json.loads(STATE.read_text()) if STATE.exists() else {}
    first, now, since = not st, time.time(), st.get("last", 0)
    alerts, notes = [], []
    if blocked(KNOWN) is False: alerts.append(f"{KNOWN} (Sift) is not blocked. Run: leash block apply")
    states = {h: blocked(h) for h in [*BLOCK, *META] if h != KNOWN}
    was = set(st.get("was_blocked", []))   # a server that you never blocked gives no warning
    alerts += [f"The block for {h} no longer works. Run: leash block apply{' meta' if h in META else ''}" for h in sorted(was) if states.get(h) is False]
    st["was_blocked"] = sorted(was | {h for h, ok in states.items() if ok})
    names, suspects = set(st.get("names", [])) | {KNOWN}, set(st.get("suspects", []))
    contacted = set(st.get("contacted", names)); seen, aliases = set(), {}   # names also holds servers that are only written in the code
    trackers.refresh(); lists = trackers.load()
    for area, url, d in cache(max(0, since - 300)):
        u = urlsplit(url); h = u.hostname or "?"
        if not (area == "MAIN APP" or OWN.search(h)): continue
        if area == "MAIN APP" or OWN.search(h): names.add(h); seen.add(h)
        if OWN.search(h) and "device_check_token" in u.path: alerts.append("Device check request found in the app cache")
        m = re.search(rb"(?i)\bdate:\s*([ -~]+GMT)", d)
        try: sent = parsedate_to_datetime(m[1].decode()).timestamp() if m else 0
        except ValueError: sent = 0
        q = parse_qs(u.query)
        if SIFT_CERT.search(d) or SIFT.search(h) or (len(q) >= 40 and {"u", "t", "ua"} <= set(q)):
            if h != KNOWN: suspects.add(h)
            elif not first and sent > since: alerts.append(f"The app reached {KNOWN} after the last check")
    v = version()
    if v != st.get("version"):
        code = code_hosts(); names |= {h for h in code if OWN.search(h) or SIFT.search(h)}
        new = sorted(set(code) - set(st.get("code", [])))
        if not first: notes.append(f"App changed from {st.get('version')} to {v}. New servers in its code: {', '.join(h + (f' (known tracker, {label})' if label else '') for h in new for label in [trackers.match(h, lists)]) or 'none'}")
        st.update(version=v, code=sorted(code), device=sorted({p.name for p in files(APP) if DEVICE.search(read(p))}))
    if st.get("device"): alerts.append(f"Device check code is in the app files: {', '.join(st['device'])}")
    if any(DATA.glob("umber-finch*")): alerts.append("Device check file (umber-finch) is in the app data folder")
    for h in sorted(names):
        answer = run("dig", "+noall", "+answer", "+time=2", "+tries=1", h)
        aliases[h] = [a.lower() for a in re.findall(r"\sCNAME\s+(\S+?)\.?\s*$", answer, re.M) if NAME.fullmatch(a.lower())]
        if SIFT.search(h) or SIFT.search(answer): suspects.add(h)
    for h in sorted(suspects - {KNOWN}):
        if blocked(h) is not False: continue
        if NEVER.match(h): alerts.append(f"Sift seems to use {h}. Claude needs that server, so do not block it. Read watch.log")
        elif NAME.fullmatch(h): alerts.append(f"New Sift server, not blocked: {h}. Run: leash block add {h}")   # the name comes from the app cache: show only a plain name
    complete, pending = len(lists) == len(trackers.LISTS), set(st.get("pending", []))
    new = set() if first else {h for h in seen - contacted - suspects if NAME.fullmatch(h)}
    labels = compare(new | pending, aliases, lists)
    for h in sorted(new | pending):
        if h in labels: alerts.append(f"New name, known tracker ({labels[h]}): {h}" + (". Claude needs that server, so do not block it" if NEVER.match(h) else "")); pending.discard(h)
        elif h.endswith(".claudeusercontent.com"): continue   # Claude makes many names under this domain
        elif complete:
            if h in pending: notes.append(f"{h} is in no tracker list"); pending.discard(h)
            else: alerts.append(f"New name, unknown: {h}")
        elif h not in pending: alerts.append(f"New name, not compared yet, because a tracker list is missing: {h}"); pending.add(h)
    if complete and not st.get("compared"):   # once: the names from before the first comparison
        old = compare(names - new, aliases, lists); st["compared"] = True
        notes.append("Known trackers among the names found so far: " + (", ".join(f"{h} ({label})" for h, label in sorted(old.items()) if NAME.fullmatch(h)) or "none"))
    alerts = sorted(set(alerts))
    stamp = time.strftime("%Y-%m-%d %H:%M")
    with (OUT / "watch.log").open("a") as f:
        for t in [f"ALERT {a}" for a in alerts] + [f"NOTE {n}" for n in notes] or [f"OK version {v}, {len(names)} names checked"]:
            print(stamp, t); print(stamp, t, file=f)
    fresh = [a for a in alerts if a not in st.get("alerts", [])]   # a warning that you already had stays in the log only
    fresh.sort(key=lambda a: a.startswith("New name"))   # a lost block is more urgent than a new name
    if fresh: notify(fresh[0] + (f" (and {len(fresh) - 1} more, see watch.log)" if len(fresh) > 1 else ""))
    st.update(last=now, names=sorted(names), suspects=sorted(suspects), alerts=alerts, contacted=sorted(contacted | seen), pending=sorted(pending)); STATE.write_text(json.dumps(st))
def install():
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    PLIST.write_bytes(plistlib.dumps({"Label": LABEL, "ProgramArguments": [sys.executable, str(COMMAND), "watch"], "StartInterval": 3600, "RunAtLoad": True,
        "StandardErrorPath": str(OUT / "watch-errors.log"), "StandardOutPath": "/dev/null"}))
    OUT.mkdir(parents=True, exist_ok=True); dom = f"gui/{os.getuid()}"
    subprocess.run(["launchctl", "bootout", f"{dom}/{LABEL}"], capture_output=True)
    subprocess.run(["launchctl", "bootstrap", dom, str(PLIST)], check=True)
    notify("Test: warnings will look like this")
    print("Installed. It checks every hour. Results:", OUT / "watch.log")
def uninstall():
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"], capture_output=True); PLIST.unlink(missing_ok=True); print("Removed.")
