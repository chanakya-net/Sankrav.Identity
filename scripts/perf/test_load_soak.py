"""Offline regression cases for remote soak reporting. No real credentials, endpoints or Azure calls."""
import datetime
import http.client
import http.server
import os
import threading
import time
import runpy
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

runner = runpy.run_path(str(Path(__file__).with_name("load-soak.py")))
scope = runner["run"].__globals__
start = datetime.datetime(2026, 12, 19, 10, tzinfo=datetime.timezone.utc)


def series(pod="first", offset=0, counts=(0, 0, 0)):
    result = []
    for metric, data in (("WorkingSetBytes", [20*2**20, 35*2**20, 50*2**20]),
                         ("RestartCount", counts), ("UsageNanoCores", [80, 70, 60])):
        points = [[(start+datetime.timedelta(minutes=offset+i)).isoformat(), v] for i, v in enumerate(data)]
        result.append(dict(metric=metric, tags={"revisionName": "v1", "podName": pod}, maxima=points[::-1]))
    return result


class SoakTests(unittest.TestCase):
    def setUp(self):
        self.print_patch = patch("builtins.print")
        self.print_patch.start()
        self.addCleanup(self.print_patch.stop)
        self.report = dict(utc=start.isoformat(), errors=[], review=[], samples=[])
        self.args = types.SimpleNamespace(host_url="https://staging.example.invalid", worker_url="http://127.0.0.1:5101",
                                          azure_host_id="host", azure_worker_id="worker", concurrency=2, requests=500,
                                          soak_seconds=180, p95_ms=100, review_growth_mib=16, out=None)

    def inspect(self, points):
        runner["inspect_metrics"]("worker", points, self.report, 16)

    def test_first_bucket_restart_and_reverse_chronology(self):
        data = series(counts=(1, 1, 1))
        self.inspect(data)
        self.assertIn("restart", self.report["errors"][0])
        self.assertEqual(15, data[0]["slope_mib_per_minute"])
        self.assertEqual(30, data[0]["fitted_growth_mib"])
        self.assertTrue(self.report["review"])

    def test_missing_tail_is_reported(self):
        self.report["ended_utc"] = (start + datetime.timedelta(hours=8)).isoformat()
        self.inspect(series())
        self.assertTrue(any("time coverage" in issue for issue in self.report["errors"]))

    def test_existing_restart_before_measurement(self):
        data = series(counts=(3, 3, 3))
        data[1]["maxima"].append([(start-datetime.timedelta(minutes=1)).isoformat(), 3])
        self.inspect(data)
        self.assertEqual([], self.report["errors"])

    def test_replica_replaced_at_zero(self):
        self.inspect(series() + series("replacement", 3))
        self.assertTrue(any("continuity" in problem for problem in self.report["errors"]))

    def test_counter_reset_in_first_bucket_with_and_without_new_restart(self):
        for final in (0, 1):
            with self.subTest(final=final):
                self.report["errors"].clear()
                data = series(counts=(0, 0, final))
                data[1]["maxima"].append([(start-datetime.timedelta(minutes=1)).isoformat(), 3])
                self.inspect(data)
                self.assertTrue(any("counter reset" in error for error in self.report["errors"]))
                self.assertEqual(bool(final), any("count increased" in error for error in self.report["errors"]))

    def test_gaps_and_tail_loss_are_rejected_per_pod_and_signal(self):
        self.report["ended_utc"] = (start + datetime.timedelta(minutes=3)).isoformat()
        for i, metric in enumerate(runner["METRICS"]):
            for missing in (0, 1):
                with self.subTest(metric=metric, missing=missing):
                    self.report["errors"].clear()
                    data = series()
                    data[i]["maxima"].pop(missing)
                    self.inspect(data + series("healthy"))
                    self.assertTrue(any(f"first {metric} missing 1" in error for error in self.report["errors"]))

    def test_full_steady_minutes_only_and_advisory_annotation(self):
        self.report["steady_utc"] = (start + datetime.timedelta(seconds=17)).isoformat()
        self.report["ended_utc"] = (start + datetime.timedelta(minutes=3, seconds=5)).isoformat()
        data = series()
        data[0]["maxima"][-1][1] = 500 * 2**20
        data[0]["maxima"][0][1] = 60 * 2**20
        with patch.dict(os.environ, GITHUB_ACTIONS="true"), patch("builtins.print") as log:
            self.inspect(data)
            self.assertTrue(log.call_args.args[0].startswith("::warning::"))
        self.assertEqual([], self.report["errors"])
        self.assertEqual(25, data[0]["change_mib"])
        self.assertEqual(60, data[0]["peak_mib"])

    def collect(self, responses):
        metrics = Mock(side_effect=responses)
        clock = Mock()
        with patch.dict(scope, time=clock, azure_metrics=metrics, utc_now=lambda: "2026-12-19T10:03:00Z"):
            runner["collect_azure"](self.args, self.report)
        for call in metrics.call_args_list:
            self.assertEqual(("2026-12-19T09:55:00Z", "2026-12-19T10:03:00Z"), call.args[1:])
        return [call.args[0] for call in clock.sleep.call_args_list]

    def test_ingestion_lag_retries_all_metrics_before_inspecting_once(self):
        for i in range(3):
            with self.subTest(metric=i):
                self.report["review"].clear()
                delayed = series()
                delayed[i]["maxima"].pop(0)
                self.assertEqual([30, 1], self.collect([delayed, series(), OSError(), series()]))
                self.assertEqual([], self.report["errors"])
                self.assertEqual(2, len(self.report["review"]))

    def test_ingestion_retry_exhaustion_and_worker_failure_keep_host_evidence(self):
        partial = series()
        partial[0]["maxima"].pop(0)
        self.assertEqual([30, 30, 1, 2], self.collect([partial] * 3 + [OSError()] * 3))
        self.assertEqual(2, len(self.report["errors"]))
        self.assertIn("WorkingSetBytes missing", self.report["errors"][0])
        self.assertIn("worker metric collection", self.report["errors"][1])
        self.assertIn("host_metrics", self.report)

    def test_real_keepalive_disconnect_evicts_socket_and_can_recover(self):
        # Exercise get_batch and the actual TCP connection pool without sending credentials or using external TLS.
        requests = []
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                requests.append(self.client_address)
                if len(requests) in (2, 203):
                    self.close_connection = True
                    return
                self.send_response_only(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                self.args.host_url = "https://127.0.0.1:" + str(server.server_port)
                self.args.concurrency = 1
                self.args.requests = 50
                self.args.p95_ms = 5000
                clock = types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None,
                                              perf_counter=time.perf_counter)
                with patch.object(http.client, "HTTPSConnection", http.client.HTTPConnection), \
                        patch.dict(scope, time=clock, utc_now=lambda: "2026-12-19T10:00:00Z",
                                   collect_azure=Mock()):
                    self.assertEqual(0, runner["run"](self.args, self.report))
                    scope["collect_azure"].assert_called_once()
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(303, len(requests))
        self.assertEqual(requests[0], requests[1])
        self.assertNotEqual(requests[1], requests[2])
        self.assertNotEqual(requests[202], requests[203])
        self.assertEqual(["warmup", "steady"], [batch["phase"] for batch in self.report["recovered_reconnects"]])
        self.assertEqual([], self.report["request_failures"])

    def test_two_attempts_fail_one_batch_and_collect_both_apps(self):
        replies = [dict(p95_ms=1)] * 2 + [http.client.RemoteDisconnected()] * 2 + [dict(p95_ms=1)] * 3
        clock = types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None)
        now = iter(["2026-12-19T10:00:00Z"] * 7 + ["2026-12-19T10:03:00Z"])
        with patch.dict(scope, utc_now=now.__next__, time=clock, sample=Mock(side_effect=replies),
                        azure_metrics=Mock(side_effect=[series(), series()])):
            self.assertEqual(1, runner["run"](self.args, self.report))
            self.assertEqual([50, 50, 500, 500, 500, 50, 50], [c.args[2] for c in scope["sample"].call_args_list])
            self.assertEqual(2, scope["azure_metrics"].call_count)
        self.assertNotIn("worker_ready", self.report)
        self.assertIn("worker_metrics", self.report)
        self.assertEqual(1, len(self.report["samples"]))
        self.assertEqual(1, len(self.report["request_failures"]))
        self.assertEqual(2, len(self.report["request_failures"][0]["attempts"]))
        self.assertEqual(1, len(self.report["errors"]))
        self.assertIn("1 failed request batch due to", self.report["errors"][0])

    def test_http_failure_cannot_hide_behind_concurrent_disconnect(self):
        clock = types.SimpleNamespace(monotonic=iter([0, 181]).__next__, sleep=lambda _: None,
                                      perf_counter=time.perf_counter)
        self.args.azure_host_id = self.args.azure_worker_id = None
        outcomes = [http.client.RemoteDisconnected(), runner["HttpFailure"](503)] + [[1] * 250] * 6
        with patch.dict(scope, time=clock, get_batch=Mock(side_effect=outcomes)):
            self.assertEqual(1, runner["run"](self.args, self.report))
        self.assertEqual([{"error": "HTTP", "status": 503}], self.report["request_failures"][0]["attempts"])
        self.assertFalse(self.report["recovered_reconnects"])

    def test_eight_hour_series_keeps_steady_window_and_detects_one_missing_minute(self):
        self.report["ended_utc"] = (start + datetime.timedelta(hours=8, seconds=42)).isoformat()
        self.report["steady_utc"] = (start + datetime.timedelta(seconds=42)).isoformat()
        data = series()
        for item in data:
            item["maxima"] = [[(start + datetime.timedelta(minutes=n)).isoformat(), 0] for n in range(480)]
        data[0]["maxima"][0][1] = 400 * 2**20
        self.inspect(data)
        self.assertFalse(self.report["errors"])
        self.assertEqual(0, data[0]["fitted_growth_mib"])
        del data[2]["maxima"][281]
        self.inspect(data)
        self.assertEqual(1, len(self.report["errors"]))
        self.assertIn("UsageNanoCores missing 1", self.report["errors"][0])

    def test_staging_has_no_local_secret_or_azure_dependency(self):
        self.args.azure_host_id = self.args.azure_worker_id = None
        with patch.dict(scope, time=types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None),
                        sample=lambda *a, **kw: dict(p95_ms=1), docker=None, azure_metrics=None):
            self.assertEqual(0, runner["run"](self.args, self.report))
        self.assertEqual("staging", self.report["profile"])


if __name__ == "__main__":
    unittest.main()
