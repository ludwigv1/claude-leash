"""The add-on that runs inside mitmproxy while `leash traffic` records. It notes where the Claude app sends data, the field names and the sizes.
It never writes values, cookies or keys, and it doesn't change the requests.
mitmproxy loads this file on its own, so it can't import the other files of the tool."""
import json, os, re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
OUT = Path(os.environ.get("LEASH_TRAFFIC_FILE", "traffic.txt"))   # capture.py sets this path
REPLY = ("remote_devices", "trusted_devices")   # the replies to these show what the server has stored about your Mac
count, sent, fields, events, reply = Counter(), Counter(), defaultdict(Counter), Counter(), defaultdict(Counter)
unread, errors, skip, stop = Counter(), Counter(), set(), []
def shape(url):
    u = urlsplit(url)
    return (u.hostname or "?") + "/".join("<id>" if len(s) > 24 or re.search(r"\d{3}", s) else s for s in u.path.split("/")[:9])
def safe(name):   # some apps put IDs or file paths in field names, so only show names that look harmless
    return name if re.fullmatch(r"[A-Za-z_$@][\w$.@-]{0,39}", name) and not re.search(r"\d{4}|[0-9a-f]{12}", name) else "<name>"
def names(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("event_name", "event_type", "event") and isinstance(v, str): events[v if safe(v) == v else "<name>"] += 1
            yield from names(v, f"{path}.{safe(str(k))}" if path else safe(str(k)))
    elif isinstance(o, list):
        for v in o[:200]: yield from names(v, path + "[]")
    else: yield path
def parse(body, kind):
    try: return json.loads(body)
    except ValueError: pass
    rows = []
    for line in body.splitlines():
        try: rows.append(json.loads(line))
        except ValueError: pass
    if not rows and "form-urlencoded" in kind: rows = dict(parse_qsl(body.decode("utf-8", "replace")))   # this skips parts without "=", because they could be values
    return rows
def short(f): return ", ".join(list(f)[:150]) + (f" ... and {len(f) - 150} more" if len(f) > 150 else "")
def save():
    out = ["Claude app traffic. Field names only, no values. IDs hidden."]
    if stop: out += ["", "STOPPED EARLY: " + stop[0]]
    out += ["", "requests | bytes sent | method and address"]
    for k, n in count.most_common():
        out.append(f"{n} | {sent[k]} | {k}")
        if fields[k]: out.append("      fields: " + short(fields[k]))
        if reply[k]: out.append("      fields in the reply: " + short(reply[k]))
    for title, c in (("Event names in usage data:", events), ("Connections passed through unread, because the program refused the test certificate:", unread), ("Requests that failed or were cancelled (for example a blocked server):", errors)):
        out += ["", title] + ([f"{n} | {x}" for x, n in c.most_common()] or ["none"])
    OUT.parent.mkdir(exist_ok=True); OUT.write_text("\n".join(out) + "\n"); OUT.chmod(0o600)
def key(r): return f"{r.method} {shape(r.pretty_url)}"
def request(flow):
    r = flow.request; k = key(r)
    body = r.get_content(strict=False) or b""
    count[k] += 1; sent[k] += len(r.raw_content or b"")
    for n, _ in parse_qsl(urlsplit(r.pretty_url).query, keep_blank_values=True): fields[k]["?" + safe(n)] += 1
    if body:
        got = parse(body, r.headers.get("content-type", ""))
        fields[k].update(names(got) if got else ["(not readable as JSON or form)"])
    if sum(count.values()) % 25 == 0: save()
def responseheaders(flow):
    if flow.response.headers.get("cf-mitigated") == "challenge" and not stop:
        # The server wants a bot check. Stop here and let Claude connect directly again.
        stop.append("the server asked for a bot check at " + shape(flow.request.pretty_url)); save()
        from mitmproxy import ctx; ctx.master.shutdown()
    # Pass replies on as they arrive. Otherwise a chat answer would only show up when it is complete.
    if not any(w in flow.request.path for w in REPLY): flow.response.stream = True
def response(flow):
    if any(w in flow.request.path for w in REPLY) and not flow.response.stream:
        try: reply[key(flow.request)].update(names(json.loads(flow.response.get_content(strict=False) or b"")))
        except ValueError: pass
def error(flow): errors[key(flow.request)] += 1
def websocket_message(flow):
    m = flow.websocket.messages[-1]
    if m.from_client: k = f"WEBSOCKET {shape(flow.request.pretty_url)}"; count[k] += 1; sent[k] += len(m.content)
def tls_clienthello(data):   # if the app refused our certificate for a server once, leave that server alone, so that part of the app works again
    if data.client_hello.sni in skip: data.ignore_connection = True; unread[data.client_hello.sni] += 1
def tls_failed_client(data):
    h = data.context.client.sni
    if h: skip.add(h); unread[h] += 1
def done():
    if count or unread or errors: save()
