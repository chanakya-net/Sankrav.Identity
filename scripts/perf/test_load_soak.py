"""Offline regression cases for remote soak reporting. No real credentials, endpoints or Azure calls."""
import datetime
import http.client
import runpy
import types
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_warmup_reconnect_and_collection_after_disconnect(self):
        replies = [dict(p95_ms=1)] * 2 + [http.client.RemoteDisconnected()] + [dict(p95_ms=1)] * 4
        clock = types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None)
        with patch.dict(scope, utc_now=lambda: (start + datetime.timedelta(minutes=3)).isoformat(), time=clock), \
                patch.dict(scope, sample=unittest.mock.Mock(side_effect=replies),
                           azure_metrics=unittest.mock.Mock(side_effect=[series(), series()])):
            self.assertEqual(1, runner["run"](self.args, self.report))
            self.assertEqual([50, 50, 500, 500, 500, 50, 50], [c.args[2] for c in scope["sample"].call_args_list])
            self.assertEqual(2, scope["azure_metrics"].call_count)
        self.assertEqual(1, len(self.report["samples"]))
        self.assertEqual(1, len(self.report["request_failures"]))

    def test_staging_has_no_local_secret_or_azure_dependency(self):
        self.args.azure_host_id = self.args.azure_worker_id = None
        with patch.dict(scope, time=types.SimpleNamespace(monotonic=iter([0, 1, 5, 181]).__next__, sleep=lambda _: None),
                        sample=lambda *a, **kw: dict(p95_ms=1), docker=None, azure_metrics=None):
            self.assertEqual(0, runner["run"](self.args, self.report))
        self.assertEqual("staging", self.report["profile"])


if __name__ == "__main__":
    unittest.main()
