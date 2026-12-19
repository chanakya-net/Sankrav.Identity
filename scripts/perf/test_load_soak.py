"""Offline regression cases for remote soak reporting. No real credentials, endpoints or Azure calls."""
import contextlib
import datetime
import ssl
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

    @contextlib.contextmanager
    def disconnect_server(self, drop_requests):
        # Exercise get_batch and the actual TCP connection pool without sending credentials or using external TLS.
        requests = []
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                requests.append(self.client_address)
                if len(requests) in drop_requests:
                    self.close_connection = True
                    return
                self.send_response_only(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                yield "127.0.0.1:" + str(server.server_port), requests
            finally:
                server.shutdown()
                thread.join()

    def test_real_keepalive_disconnect_evicts_socket_and_can_recover(self):
        # Both drops are the first GET after a previous batch. The first retry adds one wire request.
        with self.disconnect_server({51, 202}) as (origin, requests):
            self.args.host_url = "https://" + origin
            self.args.concurrency = 1
            self.args.requests = 50
            self.args.p95_ms = 5000
            clock = types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None,
                                          perf_counter=time.perf_counter)
            with patch.object(http.client, "HTTPSConnection", http.client.HTTPConnection), \
                    patch.dict(scope, time=clock, utc_now=lambda: "2026-12-19T10:00:00Z", collect_azure=Mock()):
                self.assertEqual(0, runner["run"](self.args, self.report))
                scope["collect_azure"].assert_called_once()
        self.assertEqual(302, len(requests))
        for index in (50, 201):
            self.assertEqual(requests[index - 1], requests[index])
            self.assertNotEqual(requests[index], requests[index + 1])
        self.assertEqual(["warmup", "steady"], [batch["phase"] for batch in self.report["recovered_reconnects"]])
        self.assertEqual([], self.report["request_failures"])
        self.assertEqual(1, self.report["reconnect_rate"]["recovered_batches"])
        self.assertEqual(4, self.report["reconnect_rate"]["measured_batches"])
        self.assertEqual(["1/4 measured batches recovered stale connections (25.00%)"], self.report["review"])

    def test_second_get_disconnect_fails_on_both_new_and_previously_idle_sockets(self):
        self.args.concurrency = 1
        for primed in (False, True):
            drop = 3 if primed else 2
            with self.subTest(primed=primed), self.disconnect_server({drop}) as (origin, requests), runner["remote_pool"](1) as pool:
                report = dict(request_failures=[], recovered_reconnects=[])
                url = "http://" + origin + "/health/ready"
                if primed:
                    runner["sample"](pool, url, 1, 1, True, [])
                result = runner["remote_batch"](pool, url, 3, self.args, report, "ready", "steady")
                self.assertEqual({"count": 0, "failed": True}, result)
                self.assertEqual(drop, len(requests))
                self.assertEqual(1, len(set(requests)))
                self.assertFalse(report["recovered_reconnects"])
                self.assertEqual([{"error": "RemoteDisconnected"}], report["request_failures"][0]["attempts"])

    def test_two_attempts_fail_one_batch_and_collect_both_apps(self):
        self.args.concurrency = 1
        stale = runner["StaleConnection"](http.client.RemoteDisconnected(), 500, time.perf_counter())
        replies = [[1] * 50] * 2 + [stale, http.client.RemoteDisconnected(), [1] * 500] + [[1] * 50] * 2
        clock = types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None, perf_counter=time.perf_counter)
        now = iter(["2026-12-19T10:00:00Z"] * 7 + ["2026-12-19T10:03:00Z"])
        with patch.dict(scope, utc_now=now.__next__, time=clock, get_batch=Mock(side_effect=replies),
                        azure_metrics=Mock(side_effect=[series(), series()])):
            self.assertEqual(1, runner["run"](self.args, self.report))
            self.assertEqual([50, 50, 500, 500, 500, 50, 50], [c.args[1] for c in scope["get_batch"].call_args_list])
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
        stale = runner["StaleConnection"](ConnectionResetError(), 25, time.perf_counter())
        outcomes = [stale, runner["HttpFailure"](503)] + [[1] * 250] * 6
        with patch.dict(scope, time=clock, get_batch=Mock(side_effect=outcomes)):
            self.assertEqual(1, runner["run"](self.args, self.report))
        self.assertEqual([{"error": "HTTP", "status": 503}], self.report["request_failures"][0]["attempts"])
        self.assertFalse(self.report["recovered_reconnects"])

    def test_stalls_tls_and_truncated_responses_are_never_retried_even_on_reused_sockets(self):
        errors = [TimeoutError(), ConnectionRefusedError(), ssl.SSLError(), http.client.IncompleteRead(b"short"),
                  http.client.BadStatusLine("invalid"), http.client.HTTPException()]
        for error in errors:
            with self.subTest(error=type(error).__name__):
                conn = Mock()
                conn.getresponse.side_effect = error
                report = dict(request_failures=[], recovered_reconnects=[])
                self.args.concurrency = 1
                with patch.object(http.client, "HTTPSConnection", return_value=conn) as factory, runner["remote_pool"](1) as pool:
                    result = runner["remote_batch"](pool, self.args.host_url, 1, self.args, report, "ready", "steady")
                self.assertTrue(result["failed"])
                self.assertEqual(1, factory.call_count)
                conn.close.assert_called_once()
                self.assertEqual([{"error": type(error).__name__}], report["request_failures"][0]["attempts"])
                self.assertFalse(report["recovered_reconnects"])

    def test_only_reused_sockets_before_response_headers_are_eligible(self):
        for error in (BrokenPipeError(), ConnectionResetError(), http.client.RemoteDisconnected()):
            for reused, body in ((False, False), (True, False), (True, True)):
                with self.subTest(error=type(error).__name__, reused=reused, body=body):
                    conn = Mock(sock=object() if reused else None)
                    if body:
                        conn.getresponse.return_value.status = 200
                        conn.getresponse.return_value.read.side_effect = error
                    else:
                        conn.getresponse.side_effect = error
                    expected = runner["StaleConnection"] if reused and not body else type(error)
                    with patch.object(http.client, "HTTPSConnection", return_value=conn):
                        with self.assertRaises(expected):
                            runner["get_batch"](self.args.host_url, 1, True)
                    conn.close.assert_called_once()

    def test_http_status_takes_precedence_over_concurrent_transport_failures(self):
        for errors in ([TimeoutError(), runner["HttpFailure"](503)], [runner["HttpFailure"](503), TimeoutError()]):
            with patch.dict(scope, get_batch=Mock(side_effect=errors)), runner["remote_pool"](2) as pool:
                with self.assertRaises(runner["HttpFailure"]) as failure:
                    runner["sample"](pool, self.args.host_url, 2, 2, True, [])
                self.assertEqual(503, failure.exception.status)

    def test_concurrent_error_preempts_reconnect(self):
        for error in (TimeoutError(), ssl.SSLError(), http.client.IncompleteRead(b""), ConnectionRefusedError()):
            with self.subTest(error=type(error).__name__):
                stale = runner["StaleConnection"](BrokenPipeError(), 1, time.perf_counter())
                with patch.dict(scope, get_batch=Mock(side_effect=[stale, error])), runner["remote_pool"](2) as pool:
                    with self.assertRaises(type(error)):
                        runner["sample"](pool, self.args.host_url, 2, 2, True, [])
                    self.assertEqual(2, scope["get_batch"].call_count)

    def test_reconnect_latency_includes_the_interrupted_request(self):
        reused, fresh = Mock(), Mock(sock=None)
        reused.getresponse.side_effect = http.client.RemoteDisconnected()
        fresh.getresponse.return_value.status = 200
        clock = types.SimpleNamespace(perf_counter=Mock(side_effect=[0, 0, 5.01, 5.02]))
        reconnects = []
        with patch.dict(scope, time=clock), patch.object(http.client, "HTTPSConnection", side_effect=[reused, fresh]), \
                runner["remote_pool"](1) as pool:
            result = runner["sample"](pool, self.args.host_url, 1, 1, True, reconnects)
        self.assertEqual(5010, result["p95_ms"])
        self.assertEqual(1, len(reconnects))

    def test_churn_is_bounded_and_warmup_is_excluded(self):
        for recovered, warning, failure in [(1, False, False), (2, True, False), (10, True, False),
                                            (11, True, True), (100, True, True)]:
            with self.subTest(recovered=recovered):
                events = [dict(phase="steady")] * recovered + [dict(phase="warmup")] * 10
                report = dict(recovered_reconnects=events, errors=[], review=[])
                runner["check_reconnects"](report, 100)
                self.assertEqual(warning, bool(report["review"]))
                self.assertEqual(failure, bool(report["errors"]))
                self.assertEqual(recovered, report["reconnect_rate"]["percent"])

    def test_reconnect_failure_starts_at_twenty_measured_batches(self):
        for batches in (19, 20):
            report = dict(recovered_reconnects=[dict(phase="steady")] * 3, errors=[], review=[])
            runner["check_reconnects"](report, batches)
            self.assertEqual(1, len(report["review"]))
            self.assertEqual(batches == 20, bool(report["errors"]))

    def test_recovered_slow_batch_fails_latency_gate(self):
        self.args.azure_host_id = self.args.azure_worker_id = None
        self.args.requests = self.args.concurrency = 1
        clock = types.SimpleNamespace(monotonic=iter([0, 181]).__next__, sleep=lambda _: None, perf_counter=time.perf_counter)
        stale = runner["StaleConnection"](BrokenPipeError(), 1, time.perf_counter() - 5)
        fresh = Mock(sock=None)
        fresh.getresponse.return_value.status = 200
        original = runner["get_batch"]
        def interrupt_burst(url, count, persistent, *args):
            if count == 1 and url.endswith("/health/ready") and persistent:
                raise stale
            if not persistent:
                return original(url, count, persistent, *args)
            return [1] * count

        with patch.dict(scope, time=clock, get_batch=interrupt_burst), patch.object(http.client, "HTTPSConnection", return_value=fresh):
            self.assertEqual(1, runner["run"](self.args, self.report))
        self.assertEqual([], self.report["request_failures"])
        self.assertGreaterEqual(self.report["host_ready"]["p95_ms"], 5000)
        self.assertEqual(["host_ready p95 exceeds 100 ms"], self.report["errors"])

    def test_all_rounds_reconnecting_fails_the_run(self):
        self.args.azure_host_id = self.args.azure_worker_id = None
        ticks = iter([0] + [1, 2] * 9 + [181])
        clock = types.SimpleNamespace(monotonic=ticks.__next__, sleep=lambda _: None, perf_counter=time.perf_counter)
        def reconnect(pool, url, count, concurrency, persistent, reconnects):
            reconnects.append(dict(error="RemoteDisconnected"))
            return dict(p95_ms=1)

        with patch.dict(scope, time=clock, sample=reconnect):
            self.assertEqual(1, runner["run"](self.args, self.report))
        self.assertEqual(20, self.report["reconnect_rate"]["measured_batches"])
        self.assertEqual(100, self.report["reconnect_rate"]["percent"])
        self.assertIn("exceeded 10%", self.report["errors"][0])

    def test_real_503_closes_the_socket_and_does_not_reuse_it(self):
        addresses = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                addresses.append(self.client_address)
                self.send_response_only(503 if len(addresses) == 1 else 200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = "http://127.0.0.1:" + str(server.server_port) + "/health/ready"
                with runner["remote_pool"](1) as pool:
                    with self.assertRaises(runner["HttpFailure"]) as failure:
                        runner["sample"](pool, url, 1, 1, True, [])
                    self.assertEqual(503, failure.exception.status)
                    self.assertEqual(1, runner["sample"](pool, url, 1, 1, True, [])["count"])
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(2, len(set(addresses)))

    def test_late_replica_is_reviewed_without_excusing_missing_original_pod_samples(self):
        self.report["ended_utc"] = (start + datetime.timedelta(minutes=3)).isoformat()
        late = series("late", 2)
        for item in late:
            item["maxima"] = item["maxima"][-1:]
        self.inspect(series() + late)
        self.assertEqual([], self.report["errors"])
        self.assertTrue(any("late scale-out" in note for note in self.report["review"]))
        change = next(note for note in self.report["review"] if "pod change" in note)
        self.assertIn(f"at {int(start.timestamp()) + 120},", change)
        incomplete = series()
        incomplete[0]["maxima"] = incomplete[0]["maxima"][:1]
        self.inspect(incomplete)
        self.assertTrue(any("insufficient memory" in error for error in self.report["errors"]))

    def test_insufficient_samples_without_end_or_before_final_minute_are_errors(self):
        for minutes in (None, 4):
            report = dict(utc=start.isoformat(), errors=[], review=[])
            if minutes:
                report["ended_utc"] = (start + datetime.timedelta(minutes=minutes)).isoformat()
            data = series("added", 2)
            for item in data:
                item["maxima"] = item["maxima"][-1:]
            runner["inspect_metrics"]("worker", data, report, 16)
            self.assertTrue(any("insufficient memory" in issue for issue in report["errors"]))
            self.assertFalse(any("late scale-out" in note for note in report["review"]))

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
        with patch.dict(scope, time=types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None, perf_counter=time.perf_counter),
                        sample=lambda *a, **kw: dict(p95_ms=1), docker=None, azure_metrics=None):
            self.assertEqual(0, runner["run"](self.args, self.report))
        self.assertEqual("staging", self.report["profile"])


if __name__ == "__main__":
    unittest.main()
