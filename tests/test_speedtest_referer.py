"""V12.6: Cloudflare (Nov 2026) answers 429 to non-browser clients that send no Referer on /__down. A local server imitates that.
Verifies: the preflight finds the Referer Cloudflare accepts, the download then really moves data, uploads carry Origin, and a total refusal is reported honestly."""
import os, sys, threading, time, http.client, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from monitor.checkers import speedtest_check as S

MODE = {"m": "need_referer"}; SEEN = []
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _ok(self):
        ref = self.headers.get("Referer", ""); m = MODE["m"]; SEEN.append((self.command, self.path.split("?")[0], ref, self.headers.get("Origin", "")))
        if m == "open": return True
        if m == "need_referer": return bool(ref)
        if m == "only_official": return ref.startswith("https://speed.cloudflare.com")
        return False
    def do_GET(self):
        if not self._ok():
            self.send_response(429); self.send_header("Retry-After", "3172"); self.send_header("Content-Length", "0"); self.end_headers(); return
        n = int(self.path.split("bytes=")[1]) if "bytes=" in self.path else 0
        self.send_response(200); self.send_header("Content-Length", str(n)); self.end_headers()
        sent = 0
        try:
            while sent < n: k = min(65536, n - sent); self.wfile.write(b"x" * k); sent += k
        except OSError: pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); got = 0
        if not self._ok():
            self.send_response(429); self.send_header("Content-Length", "0"); self.end_headers(); return
        while got < n: d = self.rfile.read(min(65536, n - got)); got += len(d) if d else n
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()

class Referer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), H); cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.o = (S._new_connection, S._speedtest_config)
        S._new_connection = lambda t, timeout: http.client.HTTPConnection("127.0.0.1", cls.port, timeout=timeout)
    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); S._new_connection, S._speedtest_config = cls.o
    def setUp(self):
        S._speedtest_config = lambda: {}; S._REFERER.update(value=None, until=0.0, mode="", retry_after=None); SEEN.clear()
        self.t = S._Target("Cloudflare", "http", "127.0.0.1", self.port, "cloudflare")
    def dl(self): return S._run_phase("download", self.t, 1.5, 4, 1_000_000, 4.0, None, "download")

    def test_old_behaviour_is_refused_by_the_new_cloudflare_rule(self):       # this IS the user's failure
        MODE["m"] = "need_referer"; S._REFERER.update(value=None, until=time.time() + 999); r = self.dl()
        self.assertIsNone(r["mbps"]); self.assertTrue(r["rate_limited"])
    def test_preflight_picks_dashboard_referer_and_download_works(self):
        MODE["m"] = "need_referer"; S._ensure_referer(self.t)
        self.assertTrue(S._REFERER["value"].startswith("http://localhost:")); r = self.dl()
        self.assertIsNotNone(r["mbps"]); self.assertGreater(r["mbps"], 1)
    def test_preflight_falls_back_to_cloudflares_own_referer(self):
        MODE["m"] = "only_official"; S._ensure_referer(self.t)
        self.assertEqual(S._REFERER["value"], "https://speed.cloudflare.com/"); self.assertIsNotNone(self.dl()["mbps"])
    def test_no_referer_sent_when_cloudflare_does_not_need_it(self):
        MODE["m"] = "open"; S._ensure_referer(self.t); self.assertIsNone(S._REFERER["value"]); self.assertEqual(S._REFERER["mode"], "none")
        self.dl(); self.assertTrue(all(x[2] == "" for x in SEEN))
    def test_total_refusal_is_reported_not_hidden(self):
        MODE["m"] = "refuse"; S._ensure_referer(self.t); self.assertEqual(S._REFERER["mode"], "refused"); self.assertEqual(S._REFERER["retry_after"], 3172.0)
        self.assertIsNone(self.dl()["mbps"])
    def test_upload_sends_origin_with_the_referer(self):
        MODE["m"] = "need_referer"; S._ensure_referer(self.t); SEEN.clear()
        r = S._run_phase("upload", self.t, 1.2, 2, 262144, 4.0, None, "upload")
        self.assertIsNotNone(r["mbps"]); posts = [x for x in SEEN if x[0] == "POST"]; self.assertTrue(posts and all(x[3].startswith("http://localhost:") for x in posts))
    def test_config_off_disables_referer(self):
        S._speedtest_config = lambda: {"referer": "off"}; MODE["m"] = "need_referer"; S._ensure_referer(self.t); self.assertEqual(S._REFERER["mode"], "refused")
    def test_custom_referer_from_config(self):
        S._speedtest_config = lambda: {"referer": "https://example.test/x"}; MODE["m"] = "need_referer"; S._ensure_referer(self.t)
        self.assertEqual(S._REFERER["value"], "https://example.test/x")
    def test_full_test_flow_returns_download_and_upload_without_warning(self):
        o = (S._DL_SECONDS, S._UL_SECONDS, S._DL_CHUNK); S._DL_SECONDS, S._UL_SECONDS, S._DL_CHUNK = 1.5, 1.2, 1_000_000
        try:
            MODE["m"] = "need_referer"; r = S._test_target(self.t, None, None)
        finally: S._DL_SECONDS, S._UL_SECONDS, S._DL_CHUNK = o
        self.assertIsNotNone(r); self.assertIsNotNone(r["download_mbps"]); self.assertIsNotNone(r["upload_mbps"]); self.assertEqual(r["warning"], "")
    def test_other_targets_never_get_a_referer(self):
        lt = S._Target("LS", "http", "127.0.0.1", self.port, "librespeed"); S._REFERER.update(value="http://x/", until=time.time() + 99)
        self.assertEqual(S._headers(lt), {"User-Agent": S._UA})
if __name__ == "__main__": unittest.main(verbosity=2)
