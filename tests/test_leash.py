"""You can run these tests without worry: they use made-up data and a temporary home folder.
They don't change your hosts file, your hourly watch, your proxy setting or the Claude app.

To run them, type this in the claude-leash folder: python3 -m unittest discover tests"""
import contextlib, io, json, os, shutil, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.dont_write_bytecode = True
TEMP = tempfile.TemporaryDirectory(); os.environ["HOME"] = TEMP.name   # has to come before the import below, because the tool looks up the home folder as soon as it loads
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from claude_leash import block, capture, cli, common, devtools, trackers, traffic, watch

def quiet(f, *a):
    out = io.StringIO()
    with contextlib.redirect_stdout(out): f(*a)
    return out.getvalue()

class Hosts(unittest.TestCase):
    start = "127.0.0.1 localhost\n"
    def test_block_then_undo_gives_the_same_file(self):
        for group in ("", "meta"):
            new = block.with_block(self.start, group)
            self.assertNotEqual(new, self.start); self.assertEqual(block.without_block(new, group), self.start)
    def test_second_block_adds_nothing(self):
        new = block.with_block(self.start); self.assertEqual(block.with_block(new), new)
    def test_undo_keeps_lines_of_other_people(self):
        own = self.start + "0.0.0.0 s-cdn.anthropic.com\n"
        self.assertEqual(block.without_block(block.with_block(own)), own)
    def test_undo_of_one_group_keeps_the_other(self):
        both = block.with_block(block.with_block(self.start), "meta")
        self.assertEqual(block.without_block(both, "meta"), block.with_block(self.start))
    def test_refuses_servers_that_claude_needs(self):
        for h in ("claude.ai", "api.anthropic.com", "assets-proxy.anthropic.com"):
            with self.assertRaises(SystemExit): block.missing(self.start, "found", [h])
    def test_stops_if_a_name_has_a_real_address(self):
        with self.assertRaises(SystemExit): block.with_block("203.0.113.5 s-cdn.anthropic.com\n")

class Privacy(unittest.TestCase):
    def test_ids_are_hidden_in_addresses(self):
        url = "https://claude.ai/api/organizations/12345678-aaaa-bbbb-cccc-1234567890ab/chat?secret=1"
        for f in (common.shape, traffic.shape): self.assertEqual(f(url), "claude.ai/api/organizations/<id>/chat")
    def test_field_names_without_values(self):
        self.assertEqual(list(traffic.names({"user": {"mail": "secret@example.com"}, "0123456789abcdef": 1})), ["user.mail", "<name>"])
    def test_network_log_shows_no_values(self):
        entry = {"request": {"method": "POST", "url": "https://s-cdn.anthropic.com/x?t=SECRET", "bodySize": 20, "headers": [{"name": "Cookie", "value": "SECRET"}],
                             "postData": {"mimeType": "application/json", "text": '{"title": "SECRET"}'}}, "response": {}}
        out = quiet(devtools.scan, [entry])
        self.assertIn("title", out); self.assertIn("?t", out); self.assertNotIn("SECRET", out); self.assertTrue(devtools.has_cookies([entry]))

class Reports(unittest.TestCase):
    def test_default_folder_and_setting(self):
        self.assertEqual(common.reports_folder(), common.HOME / "claude-leash-reports")
        common.SETTING.parent.mkdir(parents=True)
        try:
            common.SETTING.write_text("~/other place\n"); self.assertEqual(common.reports_folder(), common.HOME / "other place")
            common.SETTING.write_text("\n"); self.assertEqual(common.reports_folder(), common.HOME / "claude-leash-reports")
        finally: common.SETTING.unlink()

EASY = """! a comment
||tracker.example^
||third.example^$third-party
||shop.example/pixel.gif
||onesite.example^$domain=news.example
||picture.example^$image
||fine.example^
@@||fine.example^
"""
DISCONNECT = json.dumps({"license": "x", "categories": {
    "Analytics": [{"Company": {"https://company.example/": ["stats.example", "ads.example/path"], "session-replay": "true"}}],
    "Content": [{"Big": {"https://big.example/": ["big.example"]}}]}})

class Trackers(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(trackers.FOLDER, ignore_errors=True)
        p = mock.patch.object(trackers, "LEAST", 1); p.start(); self.addCleanup(p.stop)
    def fake(self, url, path): path.write_text(EASY if "easyprivacy" in url else DISCONNECT); return True
    def test_only_rules_for_a_whole_server_count(self):
        self.assertEqual(set(trackers.easyprivacy(EASY)), {"tracker.example", "third.example"})
        self.assertEqual(trackers.disconnect(DISCONNECT), {"stats.example": "Disconnect: Analytics"})
    def test_a_parent_domain_counts_but_a_similar_name_does_not(self):
        lists = {"EasyPrivacy": trackers.easyprivacy(EASY)}
        for h in ("tracker.example", "a.b.tracker.example", "A.Tracker.Example."): self.assertEqual(trackers.match(h, lists), "EasyPrivacy")
        for h in ("nottracker.example", "tracker.example.org", "example"): self.assertEqual(trackers.match(h, lists), "")
    def test_a_fresh_copy_is_not_downloaded_again(self):
        with mock.patch.object(trackers, "download", side_effect=self.fake) as d:
            trackers.refresh(); trackers.refresh(); self.assertEqual(d.call_count, 2)   # one download for each list
        self.assertEqual(set(trackers.load()), {"EasyPrivacy", "Disconnect"})
    def test_a_failed_download_waits_before_the_next_try(self):
        with mock.patch.object(trackers, "download", return_value=False) as d:
            trackers.refresh(); trackers.refresh(); self.assertEqual(d.call_count, 2)
        self.assertEqual(trackers.load(), {})
    def test_an_error_page_does_not_replace_a_good_copy(self):
        with mock.patch.object(trackers, "download", side_effect=self.fake): trackers.refresh()
        for name in trackers.LISTS: os.utime(trackers.FOLDER / name, (0, 0))   # pretend that the copies are very old
        def page(url, path): path.write_text("<html>Log in to the Wi-Fi</html>"); return True
        with mock.patch.object(trackers, "download", side_effect=page) as d: trackers.refresh(); self.assertEqual(d.call_count, 2)
        self.assertEqual(set(trackers.load()), {"EasyPrivacy", "Disconnect"})

class Watch(unittest.TestCase):
    LISTS = {"EasyPrivacy": {"tracker.example": "EasyPrivacy"}, "Disconnect": {"stats.example": "Disconnect: Analytics", "hcaptcha.com": "Disconnect: Anti-fraud"}}
    def setUp(self): shutil.rmtree(watch.OUT, ignore_errors=True)
    def run_check(self, answer, servers=(), lists=LISTS, dig=lambda *a: "", version="1.0", code=(), cached=20):
        found = [("MAIN APP", f"https://{h}/x", b"") for h in servers]
        common.DATA.mkdir(parents=True, exist_ok=True)
        if cached is None: shutil.rmtree(common.DATA)   # None: the app's data folder is missing
        with mock.patch.multiple(watch, cached_names=lambda: {f"n{i}.example" for i in range(cached or 0)}, blocked=answer, notify=mock.DEFAULT, version=lambda: version, code_hosts=lambda: {h: {"a.js"} for h in code}, files=lambda _: [], run=dig, cache=lambda newer=0: found) as m, \
             mock.patch.multiple(trackers, refresh=lambda: None, load=lambda: lists):
            return quiet(watch.check), m["notify"]
    def test_first_check_on_a_new_mac_then_a_lost_block(self):
        self.assertFalse(watch.OUT.exists())   # like a new Mac: no reports folder yet
        out, notify = self.run_check(lambda h: True)
        self.assertNotIn("ALERT", out); notify.assert_not_called()
        out, notify = self.run_check(lambda h: False)
        self.assertIn("ALERT s-cdn.anthropic.com (Sift) is not blocked", out); notify.assert_called_once()
    def test_first_check_lists_trackers_without_a_warning(self):
        out, notify = self.run_check(lambda h: True, ["a.tracker.example", "plain.example"])
        self.assertIn("NOTE Known trackers among the names found so far: a.tracker.example (EasyPrivacy)", out); notify.assert_not_called()
    def test_new_names_are_compared_and_warn_once(self):
        self.run_check(lambda h: True, ["old.example"])
        new = ["old.example", "a.stats.example", "plain.example", "abc.claudeusercontent.com", "js.hcaptcha.com"]
        out, notify = self.run_check(lambda h: True, new)
        self.assertIn("ALERT New name, known tracker (Disconnect: Analytics): a.stats.example\n", out)
        self.assertIn("ALERT New name, unknown: plain.example", out); self.assertIn("js.hcaptcha.com. Claude needs that server", out)
        for h in ("old.example", "claudeusercontent"): self.assertNotIn(h, out)
        self.assertIn("known tracker", notify.call_args[0][0]); self.assertIn("2 more", notify.call_args[0][0])
        out, notify = self.run_check(lambda h: True, new); self.assertNotIn("ALERT", out); notify.assert_not_called()
    def test_an_alias_for_a_tracker_counts(self):
        self.run_check(lambda h: True)
        out, _ = self.run_check(lambda h: True, ["cdn.claude.ai"], dig=lambda *a: "cdn.claude.ai. 60 IN CNAME x.tracker.example.\nx.tracker.example. 60 IN A 192.0.2.1\n" if a[-1] == "cdn.claude.ai" else "")
        self.assertIn("known tracker (EasyPrivacy, as x.tracker.example): cdn.claude.ai", out)
    def test_without_lists_the_name_is_compared_later(self):
        self.run_check(lambda h: True)
        out, _ = self.run_check(lambda h: True, ["a.tracker.example", "plain.example"], lists={})
        self.assertIn("New name, not compared yet, because a tracker list is missing: plain.example", out); self.assertNotIn("unknown", out)
        out, notify = self.run_check(lambda h: True)
        self.assertIn("ALERT New name, known tracker (EasyPrivacy): a.tracker.example", out); self.assertIn("NOTE plain.example is in no tracker list", out); notify.assert_called_once()
    def test_a_name_in_the_code_still_warns_when_the_app_contacts_it(self):
        self.run_check(lambda h: True)
        out, _ = self.run_check(lambda h: True, version="2.0", code=["new.claude.ai", "tracker.example"])
        self.assertIn("tracker.example (known tracker, EasyPrivacy)", out); self.assertNotIn("ALERT", out)
        self.assertIn("ALERT New name, unknown: new.claude.ai", self.run_check(lambda h: True, ["new.claude.ai"], version="2.0")[0])
    def test_an_old_warning_does_not_come_again_when_a_new_name_goes(self):
        self.run_check(lambda h: False)
        _, notify = self.run_check(lambda h: False, ["plain.example"]); self.assertIn("plain.example", notify.call_args[0][0])
        _, notify = self.run_check(lambda h: False, ["plain.example"]); notify.assert_not_called()
    def test_a_lost_block_is_shown_before_a_new_name(self):
        self.run_check(lambda h: True)
        _, notify = self.run_check(lambda h: False, ["plain.example"]); self.assertIn("The block for", notify.call_args[0][0])
    def test_claudes_own_file_servers_never_warn(self):
        self.run_check(lambda h: True)
        for lists in ({}, self.LISTS): self.assertNotIn("ALERT", self.run_check(lambda h: True, ["abc.claudeusercontent.com"], lists=lists)[0])
        self.assertEqual(json.loads(watch.STATE.read_text())["pending"], [])
    def test_a_strange_name_is_not_shown(self):
        self.run_check(lambda h: True)
        self.assertNotIn("ALERT", self.run_check(lambda h: True, ["bad;name.example"])[0])

class Blind(unittest.TestCase):
    """The watch has to say so when it can't see the app's data any more."""
    setUp, run_check, LISTS = Watch.setUp, Watch.run_check, Watch.LISTS
    def state(self): return json.loads(watch.STATE.read_text())
    def test_no_folder_or_an_empty_cache_warns_on_the_first_check_too(self):
        for cached, text in ((None, "can't open the Claude app's data folder"), (0, "finds no server names")):
            shutil.rmtree(watch.OUT, ignore_errors=True)
            out, notify = self.run_check(lambda h: True, cached=cached); self.assertIn(text, out); notify.assert_called_once()
    def test_a_folder_that_macos_refuses_warns(self):
        with mock.patch.object(watch.os, "listdir", side_effect=PermissionError): out, _ = self.run_check(lambda h: True)
        self.assertIn("can't open the Claude app's data folder", out)
    def test_a_big_drop_stays_in_the_log_but_shows_one_warning(self):
        self.run_check(lambda h: True, cached=30)
        out, notify = self.run_check(lambda h: True, cached=14); self.assertIn("less than half", out); notify.assert_called_once()
        out, notify = self.run_check(lambda h: True, cached=12); self.assertIn("less than half", out); notify.assert_not_called()
        self.assertEqual((self.state()["seen_now"], self.state()["seen_normal"]), (12, 30))
        self.assertNotIn("ALERT", self.run_check(lambda h: True, cached=25)[0]); self.assertEqual(self.state()["seen_normal"], 25)
    def test_a_low_number_becomes_normal_after_a_week(self):
        self.run_check(lambda h: True, cached=30); self.run_check(lambda h: True, cached=12)
        st = self.state(); st["low_since"] -= watch.WEEK; watch.STATE.write_text(json.dumps(st))
        self.assertNotIn("ALERT", self.run_check(lambda h: True, cached=12)[0]); self.assertEqual(self.state()["seen_normal"], 12)
    def test_an_empty_cache_never_becomes_normal(self):
        self.run_check(lambda h: True, cached=30)
        with mock.patch.object(watch, "WEEK", 0):
            for _ in range(3): self.assertIn("finds no server names", self.run_check(lambda h: True, cached=0)[0])
    def test_small_changes_and_small_caches_do_not_warn(self):
        for before, after in ((30, 15), (9, 1)):
            shutil.rmtree(watch.OUT, ignore_errors=True); self.run_check(lambda h: True, cached=before)
            self.assertNotIn("ALERT", self.run_check(lambda h: True, cached=after)[0])
    def test_a_state_file_from_an_older_version_works(self):
        self.run_check(lambda h: True); st = self.state()
        for k in ("seen_now", "seen_normal"): del st[k]
        watch.STATE.write_text(json.dumps(st))
        self.assertNotIn("ALERT", self.run_check(lambda h: True, cached=5)[0])
    def test_blind_hours_are_checked_later(self):
        self.run_check(lambda h: True); last = self.state()["last"]
        self.run_check(lambda h: True, cached=0); self.assertEqual(self.state()["last"], last)
        self.run_check(lambda h: True); self.assertGreater(self.state()["last"], last)
    def test_names_are_not_new_if_the_first_check_saw_nothing(self):
        self.run_check(lambda h: True, cached=0)
        self.assertNotIn("ALERT", self.run_check(lambda h: True, ["plain.example"])[0])
    def test_counts_names_in_real_files_and_skips_what_it_cannot_read(self):
        shutil.rmtree(common.DATA, ignore_errors=True)
        def entry(url): return bytes(12) + len(url).to_bytes(4, "little") + bytes(8) + url + b"the saved answer"
        for folder, name, data in (("Cache/Cache_Data", "a_0", entry(b"1/0/https://one.example/x")), ("Cache/Cache_Data", "b_0", entry(b"https://one.example/y")), ("Cache/Cache_Data", "c_0", b"a new format"), ("Cache/Cache_Data", "g_0", entry(b"https://[damaged/x")),
                                   ("Partitions/site/Cache/Cache_Data", "d_0", entry(b"https://claude.ai/x")), ("Partitions/site/Cache/Cache_Data", "e_0", entry(b"https://other.example/x")), ("Other", "f_0", entry(b"https://two.example/x"))):
            p = common.DATA / folder / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data)
        self.assertEqual(common.cached_names(), {"one.example", "claude.ai"}); self.assertEqual(len(list(common.cache())), 4)
    def test_status_shows_the_numbers(self):
        def status():
            with mock.patch.object(cli.shutil, "which", return_value=None), mock.patch.object(block, "status"): return quiet(cli.run_status)
        self.assertIn("not counted yet", status())
        self.run_check(lambda h: True, cached=30); self.assertIn("30 server names at the last check\n", status())
        self.run_check(lambda h: True, cached=12); self.assertIn("12 server names at the last check, 30 at the last normal one", status())
        watch.STATE.write_text("damaged"); self.assertIn("not counted yet", status())

class Proxy(unittest.TestCase):
    def test_only_listed_servers_use_the_proxy(self):
        text = capture.pac(8899, ["claude.ai"]); self.assertIn('"claude.ai"', text); self.assertIn("PROXY 127.0.0.1:8899; DIRECT", text)
    def test_cleanup_without_a_recording(self): self.assertIn("Nothing to clean up", quiet(capture.cleanup))

class Stranger(unittest.TestCase):
    """Someone who has only macOS and Python, and none of the extra programs."""
    def test_recording_without_mitmproxy_says_what_is_missing(self):
        with mock.patch.object(capture.shutil, "which", return_value=None), self.assertRaises(SystemExit) as e: capture.record(Path(TEMP.name) / "out.txt")
        self.assertIn("needs mitmproxy", str(e.exception)); self.assertFalse(capture.WORK.exists())
    def test_warning_without_terminal_notifier_uses_macos(self):
        with mock.patch.object(watch.shutil, "which", return_value=None), mock.patch.object(watch, "run") as run: watch.notify("text")
        self.assertEqual(run.call_args[0][0], "osascript")
    def test_scan_without_the_app_stops_with_a_message(self):
        with mock.patch.object(common, "APP", Path(TEMP.name) / "none.app"), self.assertRaises(SystemExit) as e: cli.need_app()
        self.assertIn("not in the Applications folder", str(e.exception))

if __name__ == "__main__": unittest.main()
