"""`leash traffic FILE`: reads a network log (HAR file) that you saved from the Claude app's developer tools.
The result has addresses, field names, sizes and event names, but never the values. Your HAR file stays as it is, so delete it yourself afterwards."""
import json
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from .common import OWN
from .traffic import events, names, parse, safe, shape
REPLY = ("remote_devices", "trusted_devices")   # the replies to these show what the server has stored about your Mac

def has_cookies(entries):
    return any(h["name"].lower() in ("cookie", "authorization") for e in entries for h in e["request"].get("headers", []))
def load(path): return json.loads(Path(path).read_text("utf-8-sig"))["log"]["entries"]
def scan(entries):
    count, sent, cached, fields, heads, reply, failed = Counter(), Counter(), Counter(), defaultdict(Counter), defaultdict(set), defaultdict(Counter), Counter()
    events.clear()
    for e in entries:
        r, a = e["request"], e.get("response", {}); url = r["url"]
        if not url.startswith(("http://", "https://", "ws://", "wss://")): continue   # other addresses, such as data:, stay inside the app
        k = f"{r['method']} {shape(url)}"
        if e.get("_fromCache"): cached[k] += 1; continue   # came from the cache, so nothing was sent
        if a.get("_error"): failed[f"{k} | {a['_error']}"] += 1
        count[k] += 1; body = (r.get("postData") or {}).get("text") or ""
        sent[k] += max(r.get("bodySize", 0), len(body.encode("utf-8", "replace")))
        for n, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True): fields[k]["?" + safe(n)] += 1
        heads[k].update(safe(h["name"].lower()) for h in r.get("headers", []) if h["name"].lower().startswith(("x-", "anthropic-")))
        if body:
            got = parse(body.encode("utf-8", "replace"), r["postData"].get("mimeType", ""))
            fields[k].update(names(got) if got else ["(not readable as JSON or form)"])
        elif r.get("bodySize", 0) > 0: fields[k]["(the log does not hold this body)"] += 1
        for m in e.get("_webSocketMessages", []):
            if m.get("type") == "send": sent[k] += len(m.get("data", ""))
        if any(w in k for w in REPLY):
            try: reply[k].update(names(json.loads((a.get("content") or {}).get("text") or "")))
            except ValueError: pass
    print("Claude app network log, from the app's developer tools. Field names only, no values. IDs hidden.")
    print("Limit: it shows the window that the tools were open for. It does not show requests that the app's main process sends.")
    def show(title, keep):
        print(f"\n{title}\nrequests | bytes sent | method and address")
        rows = [k for k, _ in count.most_common() if keep(urlsplit("//" + k.split(" ", 1)[1]).hostname or "")]
        if not rows: print("none")
        for k in rows:
            print(f"{count[k]} | {sent[k]} | {k}")
            for label, f in (("fields", fields[k]), ("special headers", sorted(heads[k])), ("fields in the reply", reply[k])):
                if f: print(f"      {label}: " + ", ".join(list(f)[:150]) + (f" ... and {len(f) - 150} more" if len(f) > 150 else ""))
    show("=== Other companies' servers ===", lambda h: not OWN.search(h))
    show("=== Anthropic's servers ===", lambda h: OWN.search(h))
    for title, c in (("=== Event names in usage data ===", events), ("=== Failed or blocked requests ===", failed), ("=== Answered from the cache, nothing sent ===", cached)):
        print("\n" + title); print("\n".join(f"{n} | {x}" for x, n in c.most_common()) or "none")
