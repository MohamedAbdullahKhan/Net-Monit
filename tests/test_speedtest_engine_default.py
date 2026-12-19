"""V12.6 guard: the built-in Cloudflare test is the DEFAULT. speedtest-cli (random far servers: Frankfurt in V10.8, Vienna/Izmir in V12.6) is opt-in only.
Also pins speedtest_check.py to the proven V11.3 behaviour."""
import os, sys, hashlib, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from monitor.checkers import speedtest_check as S

FULL = {"reachable": True, "download_mbps": 420.0, "upload_mbps": 90.0, "latency_ms": 38.0, "jitter_ms": 1.0, "server": "Cloudflare (DXB)", "host": "speed.cloudflare.com", "kind": "cloudflare", "colo": "DXB", "method_used": "cloudflare"}
PARTIAL = dict(FULL, download_mbps=None, warning="rate-limited")

class Default(unittest.TestCase):
    def setUp(self):
        self.o = (S._try_speedtest_cli, S._test_target, S._public_ip_and_isp, S._speedtest_config); self.calls = []
        S._public_ip_and_isp = lambda: ("1.2.3.4", "ISP"); S._speedtest_config = lambda: {}; os.environ.pop("NETMON_SPEEDTEST_ENGINE", None)
        def cli(cb): self.calls.append("cli"); return (212.5, 48.2, 7.9, "Far away", "h:80")
        def tgt(t, cb, icb): self.calls.append("builtin"); return dict(self.res)
        S._try_speedtest_cli, S._test_target = cli, tgt
    def tearDown(self): S._try_speedtest_cli, S._test_target, S._public_ip_and_isp, S._speedtest_config = self.o; os.environ.pop("NETMON_SPEEDTEST_ENGINE", None)
    def test_default_never_calls_speedtest_cli(self):
        self.res = FULL; r = S.check({}); self.assertEqual(self.calls, ["builtin"]); self.assertEqual(r["download_mbps"], 420.0)
    def test_rate_limited_download_is_reported_not_replaced_by_a_far_server(self):
        self.res = PARTIAL; r = S.check({}); self.assertEqual(self.calls, ["builtin"]); self.assertIsNone(r["download_mbps"])
    def test_unknown_engine_value_means_builtin(self):
        os.environ["NETMON_SPEEDTEST_ENGINE"] = "banana"; self.res = FULL; S.check({}); self.assertNotIn("cli", self.calls)
    def test_auto_is_still_available_as_explicit_opt_in(self):
        os.environ["NETMON_SPEEDTEST_ENGINE"] = "auto"; self.res = FULL; r = S.check({}); self.assertEqual(self.calls, ["cli"]); self.assertEqual(r["method_used"], "speedtest-cli")

if __name__ == "__main__": unittest.main(verbosity=2)
