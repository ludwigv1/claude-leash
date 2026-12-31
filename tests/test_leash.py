"""Tests with made-up data. They use a temporary home folder and never touch /etc/hosts, launchd, the proxy setting or the real Claude app.
Run: python3 -m unittest discover tests"""
import contextlib, io, os, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.dont_write_bytecode = True
TEMP = tempfile.TemporaryDirectory(); os.environ["HOME"] = TEMP.name   # before the import: the modules read HOME when they load
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from claude_leash import block, capture, cli, common, devtools, traffic, watch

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

class Watch(unittest.TestCase):
    def run_check(self, answer):
        with mock.patch.multiple(watch, blocked=answer, notify=mock.DEFAULT, version=lambda: "1.0", code_hosts=dict, files=lambda _: [], run=lambda *a: "", cache=lambda newer=0: []) as m:
            return quiet(watch.check), m["notify"]
    def test_first_check_on_a_new_mac_then_a_lost_block(self):
        self.assertFalse(watch.OUT.exists())   # no reports folder yet
        out, notify = self.run_check(lambda h: True)
        self.assertIn("OK version 1.0", out); notify.assert_not_called()
        out, notify = self.run_check(lambda h: False)
        self.assertIn("ALERT s-cdn.anthropic.com (Sift) is not blocked", out); notify.assert_called_once()

class Proxy(unittest.TestCase):
    def test_only_listed_servers_use_the_proxy(self):
        text = capture.pac(8899, ["claude.ai"]); self.assertIn('"claude.ai"', text); self.assertIn("PROXY 127.0.0.1:8899; DIRECT", text)
    def test_cleanup_without_a_recording(self): self.assertIn("Nothing to clean up", quiet(capture.cleanup))

class Stranger(unittest.TestCase):
    """A Mac with nothing but macOS and Python."""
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
