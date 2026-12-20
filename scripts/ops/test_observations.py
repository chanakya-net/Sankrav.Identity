from datetime import datetime, timezone, timedelta
import unittest
from check_observations import evaluate


class ObservationTests(unittest.TestCase):
    def test_monitor_distinguishes_absence_and_thresholds_without_logging_values(self):
        now = datetime.now(timezone.utc)
        limits = dict(loginFailures=20, lockouts=3, smsAttempts=5, keyMisses=1)
        sample = dict(environment='test', observed=now.isoformat(), windowSeconds=60,
                      loginFailures=1, lockouts=0, smsAttempts=2, keyMisses=0, statusP95Ms=19.9,
                      statusP99Ms=49.9, redemptionP95Ms=99.9, auditVerified=True,
                      limiterAvailable=True, syntheticLogin=True)
        self.assertFalse(evaluate(sample, 'test', now, limits))
        quiet = {**sample, 'redemptionP95Ms': None}
        self.assertFalse(evaluate({**quiet, 'redemptions': 0}, 'test', now, limits))
        self.assertEqual(['sample_unavailable'], evaluate(quiet, 'test', now, limits))
        for count in (1, False, None):
            self.assertEqual(['sample_unavailable'], evaluate({**quiet, 'redemptions': count}, 'test', now, limits))
        for key, threshold in {**limits, 'statusP95Ms': 20, 'statusP99Ms': 50, 'redemptionP95Ms': 100,
                               'auditVerified': False, 'limiterAvailable': False, 'syntheticLogin': False}.items():
            self.assertEqual([key], evaluate({**sample, key: threshold}, 'test', now, limits))
        self.assertEqual(['sample_unavailable'], evaluate(sample, 'test', now + timedelta(seconds=120), limits))
        self.assertEqual(['sample_unavailable'], evaluate({**sample, 'lockouts': None}, 'test', now, limits))
        with self.assertRaises(ValueError):
            evaluate(sample, 'live', now, limits)
