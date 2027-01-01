"""Reads what you typed after `leash` and starts the right part of the tool."""
import argparse, contextlib, io, json, os, plistlib, shlex, shutil, subprocess, sys, time
from . import behaviour, block, capture, common, cookie, devtools, overview, services, trackers, watch

def save(folder, name, scan, *args):
    """Run one scan and save its output to a file. If a scan fails, the others still run."""
    print("Scan:", name, flush=True); text = io.StringIO()
    with contextlib.redirect_stdout(text):
        try: scan(*args)
        except Exception as e: print("THIS SCAN STOPPED EARLY:", type(e).__name__, e); print("   Problem:", type(e).__name__, e, file=sys.stderr)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    p = folder / f"{name}.txt"; p.write_text(text.getvalue()); p.chmod(0o600); print("   saved to", p)
def stamp(): return time.strftime("%Y-%m-%d-%H%M%S")
def need_app():
    if not common.APP.exists(): sys.exit("The Claude Desktop app is not in the Applications folder. There is nothing to check.")
def run_scan():
    folder = common.OUT / f"scan-{stamp()}"   # a new folder each time, so you keep the old results
    for m in (overview, services, behaviour): save(folder, m.__name__.rsplit(".", 1)[1], m.scan)
def run_cookie(word): save(common.OUT, f"cookie-{stamp()}", cookie.scan, word)
def run_har(path):
    try: entries = devtools.load(path)
    except (OSError, ValueError, KeyError, TypeError) as e: sys.exit(f"Cannot read this file as a network log: {type(e).__name__}")
    save(common.OUT, f"traffic-{stamp()}", devtools.scan, entries)
    if devtools.has_cookies(entries): print("WARNING: this log holds your login cookie. Next time export the sanitized version.")
    print("The network log still holds your chats. Delete it when you have read the result:\n  rm", shlex.quote(str(common.Path(path).resolve())))
def run_traffic():
    out = common.OUT / f"traffic-{stamp()}.txt"; out.parent.mkdir(parents=True, exist_ok=True); capture.record(out)
def run_status():
    print("Claude app:", common.version()); print("Reports:   ", common.REPORTS)
    try: job = plistlib.loads(watch.PLIST.read_bytes())["ProgramArguments"]
    except Exception: job = []   # not installed, or the file is damaged
    loaded = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{watch.LABEL}"], capture_output=True).returncode == 0 if shutil.which("launchctl") else False
    print("Watch:     ", "not installed. Run: leash watch install" if not job else "starts an old script. Run: leash watch install" if str(watch.COMMAND) not in job
          else "runs every hour" if loaded else "installed but not loaded. Run: leash watch install")
    log = common.read(common.OUT / "watch.log").decode("utf8", "replace").splitlines()
    print("Last check:", log[-1] if log else "none")
    try: st = json.loads(watch.STATE.read_text()); now, normal = st["seen_now"], st.get("seen_normal", 0)
    except (OSError, ValueError, KeyError, TypeError): print("Cache:      not counted yet")   # no check so far, or one by an older version
    else: print(f"Cache:      {now} server names at the last check" + (f", {normal} at the last normal one" if now != normal else ""))
    print("Lists:     ", trackers.dates())
    if common.read(common.OUT / "watch-errors.log"): print("Problem:    the watch wrote errors to", common.OUT / "watch-errors.log")
    print("\nBlocks:"); block.status()
def main():
    ap = argparse.ArgumentParser(prog="leash", description="Check, watch and block the tracking in the Claude app on this Mac. README.md explains each command.")
    sub = ap.add_subparsers(dest="cmd", metavar="command")
    sub.add_parser("status", help="show the watch, the last check and the blocks. Changes nothing")
    sub.add_parser("scan", help="run the full check of the app, some minutes. Read-only")
    w = sub.add_parser("watch", help="run one check now, or install / uninstall the hourly check"); w.add_argument("action", nargs="?", choices=["install", "uninstall"])
    b = sub.add_parser("block", help="show the blocks, or change them in /etc/hosts (asks for your password)").add_subparsers(dest="action", metavar="action")
    b.add_parser("apply", help="add the blocks").add_argument("group", nargs="?", default="", choices=["", "meta"], metavar="meta")
    b.add_parser("undo", help="remove the lines that this tool added").add_argument("group", nargs="?", default="", choices=["", "meta", "found"], metavar="meta|found")
    b.add_parser("add", help="block a server that the watch found").add_argument("server")
    sub.add_parser("cookie", help="trace the origin of one website's cookie. Read-only").add_argument("word", help="part of the website name, for example example.com")
    sub.add_parser("traffic", help="show what the app sends, from a network log (HAR file). Without a file: record with mitmproxy. With the word cleanup: undo a broken recording. Read NETWORK-CHECKS.md first").add_argument("file", nargs="?", metavar="FILE|cleanup", help="the HAR file from the app's developer tools, or the word cleanup")
    a = ap.parse_args()
    if sys.platform != "darwin": sys.exit("leash works only on macOS.")
    if a.cmd in ("scan", "cookie") or (a.cmd == "watch" and a.action == "install"): need_app()   # the hourly check doesn't stop here, because the app is gone for a moment during an update
    if a.cmd == "status": run_status()
    elif a.cmd == "scan": run_scan()
    elif a.cmd == "watch": {"install": watch.install, "uninstall": watch.uninstall}.get(a.action, watch.check)()
    elif a.cmd == "block":
        if a.action == "add": block.add(a.server)
        elif a.action: getattr(block, a.action)(a.group)
        else: block.status()
    elif a.cmd == "cookie": run_cookie(a.word)
    elif a.cmd == "traffic": capture.cleanup() if a.file == "cleanup" else run_har(a.file) if a.file else run_traffic()
    else: ap.print_help()
