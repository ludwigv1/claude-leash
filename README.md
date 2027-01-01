# claude-leash

[![Tests](https://github.com/ludwigv1/claude-leash/actions/workflows/tests.yml/badge.svg)](https://github.com/ludwigv1/claude-leash/actions/workflows/tests.yml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)
![Platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey)
![Python 3.9 or newer](https://img.shields.io/badge/python-3.9%2B-blue)

One command, `leash`, that checks, watches and blocks tracking in the Claude Desktop app on a Mac.

**Unofficial.** This project is not affiliated with, endorsed by or supported by Anthropic. "Claude" is Anthropic's trademark.

**Before you use it**

- **It blocks a fraud check.** Anthropic lists Sift for "fraud and abuse detection" [2]. Its consumer terms forbid bypassing its protective measures [3]. This tool blocks Sift's servers. Read the terms and decide for yourself.
- **It changes `/etc/hosts` only when you run `leash block apply`, `add` or `undo`.** The table under [Commands](#commands) lists every change and how to undo it.

## Contents

- [Install](#install)
- [Usage](#usage)
- [Configuration](#configuration)
- [Warnings](#warnings)
- [How it works](#how-it-works)
- [Limitations](#limitations)
- [Security](#security)
- [Uninstall](#uninstall)
- [Development](#development)
- [Contributing](#contributing)
- [What was found, and by whom](#what-was-found-and-by-whom)
- [The public reaction](#the-public-reaction)
- [Sources](#sources)
- [Licence](#licence)

## Install

### Requirements

| Program | What it is for | Needed for | Install |
|---|---|---|---|
| macOS with the Claude Desktop app | The app that `leash` checks | Everything | [claude.ai/download](https://claude.ai/download) |
| Python 3.9 or newer, and git | Run and download the tool | Everything | `xcode-select --install` |
| LuLu | See and approve Claude's connections | Part 2 of the network guide | [LuLu page](https://objective-see.org/products/lulu.html) |
| Homebrew | Installs the next two programs | The next two programs | [brew.sh](https://brew.sh) |
| terminal-notifier | A click on a warning opens the log | `leash watch` warnings | `brew install terminal-notifier` |
| mitmproxy, on Apple silicon | Records what the app sends | `leash traffic` without a file | `brew install --cask mitmproxy` |

### Steps

Install the programs in this order. Each command goes into the Terminal app.

**1. Python and git.** They run and download the tool. You need Python 3.9 or newer. This adds Apple's versions of both:

```bash
xcode-select --install
```

**2. LuLu**, a free firewall from Objective-See. It shows which servers Claude connects to, and asks you about new connections. `leash` finds and blocks known trackers, and LuLu shows the connections that `leash` does not know.

- Download it from [the LuLu page](https://objective-see.org/products/lulu.html), move `LuLu.app` to the Applications folder and open it. It guides you through the approvals that macOS asks for.
- Its **Network Monitor** opens Netiquette, a list of live connections. It is part of LuLu, so there is nothing more to install.
- **Do not make a block rule for `Claude Helper`.** I made one, and the whole app could not connect until I deleted it. Use LuLu to see and approve connections, and use `leash block` for the trackers. The steps are in part 2 of [NETWORK-CHECKS.md](NETWORK-CHECKS.md).

**3. Homebrew**, a program that installs other programs. Follow the steps on [brew.sh](https://brew.sh).

**4. terminal-notifier.** With it, a click on a warning from the watch opens the log:

```bash
brew install terminal-notifier
```

**5. mitmproxy**, only if you want to record with `leash traffic`. Read [the risk for your account](#limitations) first. It needs an Apple silicon Mac:

```bash
brew install --cask mitmproxy
```

If a program from steps 2 to 5 is missing, `leash` still runs. macOS shows the warnings without terminal-notifier, and `leash traffic` tells you that mitmproxy is missing.

With Python 3.14 or newer (`brew install python`), `leash scan` can also read cache files packed with zstd.

### Download leash

```bash
git clone https://github.com/ludwigv1/claude-leash.git
cd claude-leash
```

To type `leash` in each folder, run this once in the `claude-leash` folder. It adds one line to `~/.zshrc`, the settings file of the terminal. Then open a new terminal window.

```bash
echo "alias leash='$PWD/leash'" >> ~/.zshrc
```

Without this step, type `./leash` in the `claude-leash` folder instead of `leash`.

## Usage

Start with `status`:

```bash
leash status
```

`status` shows if the hourly watch runs, what the last check found, how many server names it saw in the app's cache, and which servers are blocked. It changes nothing.

### Commands

| Command | What it does | What it changes on the Mac | Undo |
|---|---|---|---|
| `leash status` | Shows the watch, the last check and the blocks | Nothing | |
| `leash scan` | Full check of the app. Run it after an app update | Adds a folder `results/scan-<date>/` | Delete the folder |
| `leash cookie WORD` | Traces the origin of one website's cookie, for example `leash cookie example.com` | Adds `results/cookie-<date>.txt` | Delete the file |
| `leash watch` | One check now. Compares new server names with [two tracker lists](#tracker-lists) | Adds lines to `results/watch.log`, updates `watch-state.json`, downloads the lists to `results/tracker-lists/` | Delete the files |
| `leash watch install` | Runs that check each hour and shows a warning | Adds `~/Library/LaunchAgents/local.claude-sift-watch.plist` | `leash watch uninstall` |
| `leash block` | Shows the blocks | Nothing | |
| `leash block apply` | Blocks Sift, Segment and Datadog | Adds lines to `/etc/hosts`, after a backup. Asks for your password | `leash block undo` |
| `leash block apply meta` | Blocks Meta's script on the whole Mac. Facebook login on other sites can fail | The same | `leash block undo meta` |
| `leash block add SERVER` | Blocks one server that the watch found | The same | `leash block undo found` |
| `leash traffic FILE` | Shows what the app sends, from a network log of its developer tools: field names, no values | Adds `results/traffic-<date>.txt` | Delete the file |
| `leash traffic` | Experimental. Records what the app sends, with mitmproxy: field names, no values. **Read [the risk for your account](#limitations) first** | During the recording: the automatic proxy setting and one trusted certificate | Automatic at the end. After a crash: `leash traffic cleanup` |

- `results/` is in `~/claude-leash-reports/`, outside this repository. The tool creates the folder. `leash status` shows which folder it uses.
- `undo` removes only the lines that this tool added. They end in `# claude-leash`. The backups stay as `/etc/hosts.claude-leash-<date>`.
- Never put `sudo` before `leash`. It asks for the password itself, only for the change to `/etc/hosts`.
- One public audit says that Segment is no longer in the desktop app [11]. The block for it covers older versions.

## Configuration

### Reports folder

To use another folder for the reports, write its path into a setting file. The watch uses it from the next check. Old reports stay in the old folder. Do not choose Desktop, Documents or Downloads: macOS can refuse them to the hourly watch.

```bash
mkdir -p ~/.config/claude-leash
echo "~/Private/leash-reports" > ~/.config/claude-leash/reports-folder
```

To go back to the default, delete that file.

## Warnings

The watch finds a problem and names the command. You decide and run it.

| Warning | Do this |
|---|---|
| `New Sift server, not blocked: NAME` | `leash block add NAME`, then quit Claude and open it again |
| `s-cdn.anthropic.com (Sift) is not blocked` | Run `leash block apply` if you want the block. This also comes on a Mac where you never blocked anything |
| `The block for NAME no longer works` | Run the command in the warning. A macOS update can reset `/etc/hosts` |
| `Sift seems to use NAME. Claude needs that server` | Do not block it. A block would stop Claude |
| `The app reached s-cdn.anthropic.com after the last check` | Quit Claude and open it again. If the warning comes back, look at `leash block` |
| `Device check ...` | Run `leash scan` and keep the result |
| `New name, known tracker (LIST): NAME` | The app loaded something from a server that is on a tracker list. If `leash block` shows the name as `OPEN`, run `leash block apply`. For other names, `leash` has no block. Do not block a server that the warning says Claude needs |
| `New name, unknown: NAME` | The server is on neither list. That does not make it safe, and it does not make it a tracker. It can be the logo of a connector. Search for the name before you decide |
| `The watch can't open the Claude app's data folder` | Check that the Claude app is installed and that you have opened it once. If it is, macOS may refuse access. Until this is solved, the watch can't find new servers |
| `The watch finds no server names` or `less than half of the usual server names` | If you cleared the cache, use Claude as usual: the warning ends when enough names are back. If you did not, an app update may have moved or changed the files. Look for a newer version of this tool |
| `New name, not compared yet` | A list is missing, for example because the Mac was offline. The watch compares the name later and writes the result to `watch.log` |

The watch counts the server names in the whole cache at each check and compares the number with the last normal one. It warns below half, if the normal number was 10 or more, and always at zero. A number that stays low for a week becomes the new normal. Zero never does. One gap remains: if an update starts a new cache and leaves the old files in place, the number stays normal and this warning does not come.

`leash block add` accepts only a server that the watch found, and it refuses the main servers that Claude needs. The watch can be wrong. If Claude stops working after a block, use the undo command.

## How it works

### Tracker lists

The watch compares each new server name with two public lists:

| List | Licence | What `leash` uses |
|---|---|---|
| [EasyPrivacy](https://easylist.to/) by the EasyList authors | GPL 3 or CC BY-SA 3.0 [13] | Rules for a whole server. Not the rules for one path, one website or one file type |
| [Disconnect Tracker Protection](https://github.com/disconnectme/disconnect-tracking-protection) by Disconnect, Inc. | CC BY-NC-SA 4.0, no commercial use [14] | All groups except `Content`, which also holds ordinary servers such as `gstatic.com`, and `ConsentManagers` |

- **The lists are not in this repository**, because their licences differ from MIT. The watch downloads them from `easylist.to` and `raw.githubusercontent.com`, and again when a copy is more than 4 days old. After a failed download it waits 6 hours. If LuLu asks about `curl` and one of these two servers, this is why.
- **The comparison runs on your Mac.** The two servers see your IP address and that `curl` downloaded a list. They do not get the names that the watch found.
- A name also counts if a domain above it is on a list: `a.tracker.example` matches `tracker.example`. If a name is an alias for another server, the watch compares that server too. Sift was hidden behind such an alias.
- The first comparison writes the trackers among the names it already knows to `watch.log`, without a warning.
- If you delete a list, the watch downloads it again at the next check. `leash status` shows the date of each copy.

## Limitations

| Method | Result |
|---|---|
| Files and caches (`leash scan`) | Works. Shows traces of past requests, not all of them |
| LuLu | Shows which process connects to which server, not the content |
| Chrome's recording option, `--log-net-log` | I tried it with app 20.12914.0. It wrote no log |
| `SSLKEYLOGFILE`, a file with the encryption keys | I tried it too. The app wrote no keys |
| The app's developer tools (**Help > Troubleshooting > Enable Developer Mode**) | They show the requests of the window, not those of the app's main process |
| `leash traffic`, with mitmproxy | Built to record both. Not tested on macOS or with the real app |

**Risk of `leash traffic` for your account: not tested, so there is no promise that it is safe.** mitmproxy changes no request, but it makes the connection to Anthropic itself, in place of the Claude app. In January 2026, Thariq of Anthropic wrote that abuse filters had banned accounts that used Claude subscriptions through third-party programs, and that all bans they knew of were lifted [12]. That case was about other programs, not about a debugging proxy with the official app.

What the command does to limit harm:

- It adds no network extension.
- Only Anthropic's servers and the servers in the block list go through it.
- It removes its proxy setting and certificate at the end.
- It stops at the first bot check.

Do not run it on an account that you cannot afford to lose. In the EU, a GDPR access request to Anthropic asks what data it holds about you, with no technical risk. The steps for each method are in [NETWORK-CHECKS.md](NETWORK-CHECKS.md).

## Security

- The tool uploads nothing about you and only reads the Claude app's files. It uses the network for two things: `watch` downloads the [tracker lists](#tracker-lists), and some commands look up server names.
- `status`, `scan` and `block` look up the names of the tracking servers, to test the block. **`watch` looks up every server name that it has collected, each hour**, to find aliases for Sift. Your DNS provider can see these names. Most of them it has seen before, when Claude contacted the servers.
- Any program that can edit this folder can change what runs each hour, and what runs when you type your password for a block. That includes AI tools with access to the folder. Read a change before you run `leash block`.
- The results are private: they show which services and websites left traces in the app. Do not share them without reading them first.
- The watch needs no administrator rights, on purpose. That is why it warns and does not block by itself.

## Uninstall

The hourly item and the line in `~/.zshrc` hold the full path of the tool. If you move the folder, correct that line and run `leash watch install`.

To remove everything:

```bash
leash block undo
leash block undo meta
leash block undo found
leash watch uninstall
```

Then delete the `alias leash=` line in `~/.zshrc`, this folder, the reports folder and, if you made it, `~/.config/claude-leash/`.

## Development

`leash` is only the start file. `claude_leash/cli.py` reads what you typed and calls one module. Each module does one job. The tests use made-up data and a temporary home folder:

```bash
python3 -m unittest discover tests
```

GitHub runs the same tests on macOS after each push. The Tests badge shows the result. It covers the made-up data only, not the real Claude app.

## Contributing

Report a bug or a question as a [GitHub issue](https://github.com/ludwigv1/claude-leash/issues). Before you paste output, remove private data: the results show which services and websites left traces in the app.

## What was found, and by whom

As of 31 December 2026. This section repeats what Anthropic, researchers and news sites have published. The numbers point to the sources at the end. It is about three different things:

| Name | What it is | State |
|---|---|---|
| Umber Finch | Anthropic's device check inside the desktop app | Ended and removed in 20.3155.2 [1] |
| Glistening Summit | Anthropic's browser fingerprint code | Not in 20.10192.1, according to LiteLoaderCC [4] |
| Sift | Script of an outside fraud-detection company | Still in the newest builds that LiteLoaderCC checked [4] |

### Confirmed by Anthropic

**Umber Finch** [1]

- The test ran from 15 to 27 December 2026 on fewer than 10% of the Free, Pro, Max and Ultra accounts that use the app. Team, Enterprise and API accounts were not in it.
- It collected machine IDs, serial numbers and security chip keys, which the app hashed. It also collected hardware, disk encryption and antivirus status, VPN or proxy use, time zone, language and country.
- Anthropic says that it did not read chats, documents or typed text, and that it is deleting the data, except where the law requires it to keep some.
- Its stated reason is fraud: fake accounts that are created in bulk and resold. It admits that the code was broader than the test needed.
- A file named Umber Finch on your Mac does not prove that the check ran.

**Sift** is on Anthropic's public list of subprocessors, for fraud and abuse detection [2].

### Reported by others

**Umber Finch.** LiteLoaderCC took the module apart. On Windows it built a report with 136 fields [4]. On a Mac, Patrick Wardle counted at least 37 details that it could read, The Next Web reports [5]. Both say that it could count key presses for five seconds, but not which keys [4][5].

**Sift**

- LiteLoaderCC and David Bellamy report that the script loads from `s-cdn.anthropic.com`, and that this name is an alias for `b-0.hexagon-cdn.com` [4][6]. Bellamy identifies that server as Sift's and calls the method CNAME cloaking [6].
- LiteLoaderCC recorded two requests with 77 and 79 fields: screen, graphics, audio and canvas fingerprints, time zone and, after login, the account ID [4].
- Bellamy published one saved request from 11 September 2026. He says that it holds the title of a private chat, the chat's address and an account ID, but no message text [6].
- The Next Web writes that it cannot confirm on its own that the file is unchanged. It also reports on another user, who found 14 requests on their Mac, none with a private chat title. That user says that the newer code seems designed to stop this [7].

**Glistening Summit**

- LiteLoaderCC and AppleInsider report that it could read browser and graphics details for a fingerprint, and that it was switched off in the copy inside 20.3155.2 [4][8].
- Notebookcheck reports that several Reddit users found its saved timestamps in their browsers, with dates up to 28 December [9]. AppleInsider points out that the desktop app can create such a record before it contacts Anthropic's server [8].

### Open questions, according to the reports

- AppleInsider: it is unclear if Glistening Summit ever sent user data to Anthropic. No public recording shows it [8].
- The Next Web: nobody has shown how many users had chat titles sent to Sift, what Sift kept, or if it still happens [7].
- The Next Web: Anthropic has not said if the Umber Finch test led to bans [5].

The Next Web found no public answer from Anthropic or Sift about the chat titles [7].

## The public reaction

This part reports what others said. These are their opinions and claims, not findings of this project.

- Users called Umber Finch spyware. On Reddit and other networks, people discussed cancelling, refunds and lawsuits [10].
- Nadim Kobeissi, a director of the security firm Symbolic Software, called Claude "malware" and told people to uninstall it [5].
- Patrick Wardle of Objective-See disagreed. From what he could verify on macOS, he would not call it spyware, and he found the fraud explanation plausible. He could not open the encrypted part [5].
- Two users sued Anthropic in a federal court in California. They claim, among other things, invasion of privacy. No court has ruled on this [5].
- Addy Osmani of Anthropic apologised on X. He wrote that the company should have been far more open about the check, and that people have a right to be upset [10].
- After the removal, users found Sift and Glistening Summit in the updated app. Anthropic's notice about Umber Finch mentions neither [1][9].

## Sources

1. [Anthropic, "Removing a fraud prevention test from Claude"](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude)
2. [Anthropic, list of subprocessors](https://trust.anthropic.com/subprocessors)
3. [Anthropic, consumer terms](https://www.anthropic.com/legal/consumer-terms)
4. [LiteLoaderCC, code analysis](https://github.com/LiteLoaderCC/claude-risk-control-report/blob/main/README.en.md)
5. [The Next Web, on Wardle's analysis, Kobeissi and the lawsuit](https://thenextweb.com/news/claude-desktop-hidden-device-check-umber-finch-anthropic)
6. [David Bellamy, saved cache files](https://github.com/DavidBellamy/claude-sift-beacon-evidence). The repository shows the title of a private chat
7. [The Next Web, on the chat titles](https://thenextweb.com/news/claude-chat-titles-sift-mac-app-bellamy)
8. [AppleInsider, on Glistening Summit](https://appleinsider.com/articles/26/12/31/first-claude-desktop-data-stealer-deletion-opened-the-door-for-a-second)
9. [Notebookcheck, on Sift and Glistening Summit](https://www.notebookcheck.net/Glistening-Summit-and-Sift-fingerprinters-found-in-Claude-after-Umber-Finch-removal.1491946.0.html)
10. [MacRumors, on the reaction and the apology](https://www.macrumors.com/2026/12/29/anthropic-removes-claude-spyware/)
11. [B1anYu, desktop audit of 20.3155.1](https://github.com/B1anYu/claude-telemetry-audit/blob/main/telemetry/desktop.md), in Chinese
12. [Thariq of Anthropic, 9 January 2026, copy of the thread](https://threadreaderapp.com/thread/2009689809875591565.html)
13. [EasyList, licences](https://easylist.to/pages/licence.html)
14. [Disconnect, licence of the lists](https://github.com/disconnectme/disconnect-tracking-protection/blob/master/LICENSE)

## Licence

[MIT](LICENSE) for the code in this repository. The two tracker lists have [their own licences](#tracker-lists).
