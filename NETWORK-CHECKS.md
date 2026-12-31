# Live checks of the Claude app: LuLu and mitmproxy

Written 2026-12-31 for Claude 20.12914.0. Install LuLu before part 2 and mitmproxy before part 4. The steps are in [README.md](README.md).

## 1. App scan

```bash
leash scan
```

It writes a new folder in `~/claude-leash-reports/results/`. It only reads. It can take some minutes.

Background items that need administrator rights are not in the scan. To see them:

```bash
sudo sfltool dumpbtm | grep -i -B4 -A8 -E 'claude|anthropic'
```

## 2. LuLu: which servers each process contacts

**Mental model:** LuLu sits between your programs and the network. It knows the process and the destination. It cannot read the content.

1. **See live connections.** Click the LuLu icon in the menu bar, then **Network Monitor**. This opens Netiquette [1]. Look for `Claude` and `Claude Helper`.
2. **See the current rules.** Click the LuLu icon, then **Rules**, then **Show**. Search for Claude.
3. **Know the default.** LuLu's default setting "Allow Installed Applications" lets programs that were on the Mac before LuLu connect without an alert [1]. So no alert does not mean no connection.
4. **Get an alert for each new server.** Turn off "Allow Installed Applications" in LuLu's settings, and delete the Claude rules in the rules window. Then use Claude. For each alert, open **Details and Options** and set the rule scope to **Remote Endpoint**. If you keep the default scope, one click allows the whole process.
5. **Allow** these, or Claude stops working: `claude.ai`, `api.anthropic.com`, `assets-proxy.anthropic.com`, `downloads.claude.ai`, `*.claudeusercontent.com`.

**Do not make a block rule for `Claude Helper`.** On the author's Mac, that rule stopped the whole app from connecting until it was deleted. If this happens to you, delete the rule in LuLu's rules window, then quit Claude and open it again.

**Limits**

- LuLu's page says that name blocking works only for some Apple network libraries, and that Chrome-type browsers are IP-only [1]. Claude uses the same engine as Chrome.
- Many Anthropic names can share one IP address. LuLu cannot tell them apart.
- With the hosts block active, Sift fails before a real connection starts.

## 3. The app's own developer tools: what is in the requests

Use this part before part 4. It needs no certificate, no proxy and no extension, and it changes no request.

**Mental model:** the Claude window is a web page inside a Chrome-type browser. The browser part sees each request before encryption. The developer tools show that list, so nothing has to sit between Claude and its server.

**What it changes on the Mac:** one setting, in `~/Library/Application Support/Claude/developer_settings.json`. Claude restarts once when you turn it on [5].

**Set up**

1. In Claude: **Help > Troubleshooting > Enable Developer Mode**, then confirm. Claude restarts and shows a **Developer** menu [5].
2. Press Cmd+Option+I. Two windows can open: one for the title bar and one for the main content. Use the main content window [6].

**Capture**

1. Open the **Network** tab. Turn on **Preserve log**. Leave **Disable cache** off.
2. Click in the Claude window and press Cmd+R, so that the start requests are in the list too.
3. Use Claude for three minutes: new chat with a harmless text, projects, settings, the connector list, the list of linked computers. Do not open private chats. Do not unlink the Mac.
4. In the Network tab, click the download arrow (**Export HAR (sanitized)**). Save it in Downloads as `claude.har`. "Sanitized" removes cookies and the login header. It keeps the text of your chats [7].
5. Run `leash traffic ~/Downloads/claude.har`. It writes field names only, no values.
6. Read the result, then delete the log: `rm ~/Downloads/claude.har`.

**Cookies sent to Google:** the sanitized log does not hold them. In the Network tab, type `google` in the filter, click a request and open its **Cookies** tab.

**Undo**

1. **Developer > Open Developer Config File**. Change `true` to `false` after `allowDevTools`, and save [5].
2. Quit Claude with Cmd+Q and open it again. The Developer menu must be gone.

**Security:** never paste code from another person into the Console tab. It runs with your login.

**Not covered:** requests from the app's main process. The registration of the Mac (`machine_id`, computer name) is one of them, according to the B1anYu audit [10]. The list of linked computers can still show which fields the server keeps.

**Tested:** `leash traffic FILE` with made-up data only. The menu names come from the sources, not from a test.

## 4. mitmproxy: the independent check

**Mental model:** mitmproxy is a proxy: a program that Claude sends its requests through. It shows Claude its own certificate, reads the request, and sends it on without a change. Claude accepts this only while your Mac trusts that certificate.

This uses mitmproxy as a normal proxy. It adds **no network extension**, so it is not a second filter next to LuLu [8].

**What `leash traffic` changes, and undoes itself**

| Change | Scope | Undo |
|---|---|---|
| Automatic proxy setting of the active network | Only Anthropic's servers and the servers in `leash block`. All other traffic goes direct | Automatic at the end |
| One trusted certificate in your login keychain | New for each recording | Automatic at the end, with its key |

**If something goes wrong**

- If the proxy stops, macOS programs connect directly. The setting contains this fallback.
- If a part of Claude refuses the certificate, that server is left alone after the first refusal. The result lists it as unread.
- If the server asks for a bot check, the recording stops at once.
- If the Mac or the terminal crashed: `leash traffic cleanup`. You can run it at any time.

**Risk that stays:** Claude's requests change in nothing, but the encrypted connection to Anthropic is made by mitmproxy. How Anthropic's server treats that was not tested. In January 2026, an Anthropic employee wrote that abuse filters had banned accounts that used Claude subscriptions through third-party programs, and that all bans they knew of were lifted [9]. There is no promise that a recording is safe for your account.

**Steps**

1. Close other browsers that have claude.ai open. Disconnect any VPN.
2. `brew install --cask mitmproxy` (Apple silicon only). The command `mitmdump --version` must work in the terminal. Do not open or allow "Mitmproxy Redirector". This method does not need it.
3. Quit Claude with Cmd+Q, then run `leash traffic`. macOS asks for your password.
4. Open Claude. If it does not load, press Ctrl+C in the terminal at once.
5. Use Claude for three minutes: a new chat with a harmless text, projects, settings, the connector list. Do not use Code or Cowork, because they can refuse the certificate. Do not unlink the Mac.
6. Quit Claude, then press Ctrl+C in the terminal. It must print "Proxy setting: off", "Test certificate: removed" and "Key and temporary files: deleted".
7. Optional: `brew uninstall --cask mitmproxy`.

**Check the cleanup yourself.** The first command must print nothing. The second must not show `ProxyAutoConfigEnable : 1`.

```bash
security find-certificate -a -c mitmproxy
scutil --proxy
```

**Security:** during the recording, mitmproxy can read your chats and your login cookie. Nothing of this is saved. The result holds field names only.

**Not covered:** programs that ignore the macOS proxy setting, other companies' servers that are not in `leash block` (a firewall such as LuLu shows those connections), and requests to Google.

**Tested on Linux** with Electron 45.8.2 and local test servers: recording, blocked server, refused certificate, bot check, closed terminal, crash and cleanup. **Not tested:** macOS, the real Claude app, and Anthropic's real servers.

## Law, Germany

§ 69d(3) UrhG lets a person who may use a program observe, study and test how it works while using it. § 69g(2) UrhG makes contract terms against this void. Read the text of the law [4]. This is not legal advice.

## Sources

1. [LuLu product page](https://objective-see.org/products/lulu.html), version 4.6.0
2. [mitmproxy modes](https://docs.mitmproxy.org/stable/concepts/modes/) and the [redirector source code](https://github.com/mitmproxy/mitmproxy_rs/blob/main/mitmproxy-macos/redirector/network-extension/InterceptConf.swift)
3. [mitmproxy certificates](https://docs.mitmproxy.org/stable/concepts/certificates/)
4. [§ 69d UrhG](https://www.gesetze-im-internet.de/urhg/__69d.html) and [§ 69g UrhG](https://www.gesetze-im-internet.de/urhg/__69g.html)
5. [Developer menu on and off](https://www.heropy.dev/en/s/103), November 2026
6. [MCP documentation, debugging](https://modelcontextprotocol.io/docs/2026-07-28/tools/debugging)
7. [Chrome developer tools source, HAR export](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/models/har/Log.ts)
8. [LuLu issue 530](https://github.com/objective-see/LuLu/issues/530). It names other filters, not mitmproxy
9. [Statement by an Anthropic employee, January 2026, copy](https://threadreaderapp.com/thread/2009689809875591565.html)
10. [B1anYu, desktop audit](https://github.com/B1anYu/claude-telemetry-audit/blob/main/telemetry/desktop.md), in Chinese
