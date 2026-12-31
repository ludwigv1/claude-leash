"""`leash traffic` without a file: records what the Claude app sends, using mitmproxy as a normal proxy. It adds no network extension, so it can't get in the way of LuLu.
While it records, two things on your Mac are different: the automatic proxy setting of your network, and one extra trusted certificate.
Both are undone at the end. The certificate's key is new each time and gets deleted too."""
import hashlib, http.server, json, os, re, shutil, signal, socket, ssl, subprocess, sys, threading, time
from . import block, common
WORK = common.HOME / ".leash-capture"   # holds the key, the certificate and the notes for the cleanup, and is deleted after the recording
KEYCHAIN = common.HOME / "Library/Keychains/login.keychain-db"
OWN = ["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"]

def sh(*a): return subprocess.run([str(x) for x in a], capture_output=True, text=True)
def free_port():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
def pac(port, hosts):
    """The rule file for macOS: only these servers go through the proxy. With DIRECT at the end, the app still connects if the proxy stops."""
    return ("function FindProxyForURL(url, host) {\n  var names = " + json.dumps(sorted(hosts)) + ";\n  for (var i = 0; i < names.length; i++)\n"
            "    if (host == names[i] || dnsDomainIs(host, '.' + names[i])) return 'PROXY 127.0.0.1:" + str(port) + "; DIRECT';\n  return 'DIRECT';\n}\n")
def serve(text):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", "application/x-ns-proxy-autoconfig"); self.end_headers(); self.wfile.write(text.encode())
        def log_message(self, *a): pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{s.server_port}/leash.pac"
def service():
    """The network you are using now, for example Wi-Fi."""
    dev = re.search(r"interface: (\S+)", sh("route", "-n", "get", "default").stdout)
    m = dev and re.search(r"\(\d+\) (.+)\n\(Hardware Port: .*, Device: " + re.escape(dev[1]) + r"\)", sh("networksetup", "-listnetworkserviceorder").stdout)
    return m[1] if m else None
def auto(svc):
    out = sh("networksetup", "-getautoproxyurl", svc).stdout
    url = re.search(r"URL: (.*)", out); return ("" if not url or url[1] == "(null)" else url[1]), "Enabled: Yes" in out
def cleanup():
    """Undo everything the recording changed. You can run it whenever you like, even twice. Returns True if nothing is left over."""
    if not WORK.exists(): print("Nothing to clean up."); return True
    ok, state, ca = True, {}, WORK / "mitmproxy-ca-cert.pem"
    try: state = json.loads((WORK / "state.json").read_text())
    except (OSError, ValueError): pass
    if state.get("service"):
        s = state["service"]
        if state.get("old_url"): sh("networksetup", "-setautoproxyurl", s, state["old_url"])
        sh("networksetup", "-setautoproxystate", s, "off")
        if auto(s)[1]: ok = False; print(f"PROBLEM: the proxy setting is still on. Turn it off in System Settings > Network > {s} > Details > Proxies > Automatic proxy configuration.")
        else: print("Proxy setting: off")
    if state.get("sha1"):
        sh("security", "remove-trusted-cert", ca); sh("security", "delete-certificate", "-Z", state["sha1"], KEYCHAIN)
        if state["sha1"] in sh("security", "find-certificate", "-a", "-Z", KEYCHAIN).stdout: ok = False; print("PROBLEM: the certificate is still there. Open Keychain Access, search for mitmproxy and delete it.")
        else: print("Test certificate: removed")
    if ok: shutil.rmtree(WORK); print("Key and temporary files: deleted")
    else: print("Then run: leash traffic cleanup")
    return ok
def interrupt(*_): raise KeyboardInterrupt
def record(out):
    if not shutil.which("mitmdump"): sys.exit("This command needs mitmproxy, an extra program. All other commands work without it. Read NETWORK-CHECKS.md, part 4, first.")
    if WORK.exists(): sys.exit("An earlier recording was not cleaned up. Run: leash traffic cleanup")
    if sh("pgrep", "-x", "Claude").stdout.strip(): sys.exit("Claude is open. Quit it with Cmd+Q, then start again. Nothing was changed.")
    svc = service()
    if not svc: sys.exit("Cannot find the active network. Disconnect any VPN. Nothing was changed.")
    old_url, on = auto(svc)
    if on or re.search(r"(HTTPS?|SOCKS)Enable : 1", sh("scutil", "--proxy").stdout): sys.exit("This Mac already uses a proxy. Nothing was changed.")
    for s in (signal.SIGTERM, signal.SIGHUP): signal.signal(s, interrupt)   # clean up even if someone closes the terminal window
    WORK.mkdir(mode=0o700); state, proxy = {}, None
    def note(**k): state.update(k); (WORK / "state.json").write_text(json.dumps(state))   # saved before each change, so the cleanup knows what to undo even after a crash
    try:
        port, ca = free_port(), WORK / "mitmproxy-ca-cert.pem"
        proxy = subprocess.Popen(["mitmdump", "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port), "--set", f"confdir={WORK}", "--set", "connection_strategy=lazy",
                                  "-s", str(common.Path(__file__).with_name("traffic.py"))], env={**os.environ, "LEASH_TRAFFIC_FILE": str(out)}, start_new_session=True)
        for _ in range(100):
            with socket.socket() as s:
                if ca.exists() and s.connect_ex(("127.0.0.1", port)) == 0: break
            if proxy.poll() is not None: break
            time.sleep(0.2)
        else: proxy.terminate()
        # Try the proxy with one harmless request before changing anything. It has no account data in it.
        code = "" if proxy.poll() is not None else sh("curl", "-sS", "-m", "20", "-o", os.devnull, "-w", "%{http_code}", "--noproxy", "", "--cacert", ca, "-x", f"http://127.0.0.1:{port}", "https://api.anthropic.com/").stdout
        if code in ("", "000", "502"):   # 502 is the proxy saying that it couldn't reach the server
            print("The proxy does not work on this Mac. Nothing was changed for Claude."); return
        note(sha1=hashlib.sha1(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest().upper())
        print("macOS now asks for your password, to trust the test certificate.")
        if sh("security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k", KEYCHAIN, ca).returncode: print("The certificate was not accepted. Claude was not touched."); return
        note(service=svc, old_url=old_url)
        sh("networksetup", "-setautoproxyurl", svc, serve(pac(port, set(OWN) | set(block.BLOCK) | set(block.META))))
        if not auto(svc)[1]: print("macOS did not accept the proxy setting."); return
        print("Recording field names, no values.\n1. Open Claude and use it.\n2. Quit Claude with Cmd+Q.\n3. Press Ctrl+C here.\nIf Claude does not load, press Ctrl+C here at once. That undoes everything.")
        proxy.wait(); print("The recording stopped by itself. Read the first lines of the result.")
    except KeyboardInterrupt: pass
    finally:
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP): signal.signal(s, signal.SIG_IGN)   # an impatient second Ctrl+C shouldn't stop the cleanup
        print("\nCleaning up."); cleanup()
        if proxy and proxy.poll() is None:
            proxy.send_signal(signal.SIGINT)
            try: proxy.wait(10)
            except subprocess.TimeoutExpired: proxy.kill()
        print("Saved to" if out.exists() else "Nothing was captured. Expected file:", out)
