"""Evaluate a private telemetry sample in the collector. Log fixed alarm names only."""
import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sys


def evaluate(data, environment, now, limits):
    if data['environment'] != environment:
        raise ValueError('environment')
    stamp = datetime.fromisoformat(data['observed'].replace('Z', '+00:00'))
    seconds = data['windowSeconds']
    if type(seconds) is not int or not 1 <= seconds <= 3600 or not 0 <= (now - stamp).total_seconds() < 2 * seconds:
        return ['sample_unavailable']
    alarms = []
    thresholds = {
        'statusP95Ms': 20, 'statusP99Ms': 50, 'redemptionP95Ms': 100,
        'loginFailures': limits['loginFailures'], 'lockouts': limits['lockouts'],
        'smsAttempts': limits['smsAttempts'], 'keyMisses': limits['keyMisses'],
    }
    for name, threshold in thresholds.items():
        value = data.get(name)
        if type(threshold) not in (int, float) or not math.isfinite(threshold) or threshold <= 0:
            raise ValueError('threshold')
        if (name == 'redemptionP95Ms' and name in data and value is None
                and type(data.get('redemptions')) is int and data['redemptions'] == 0):
            continue
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            alarms.append('sample_unavailable')
        elif value >= threshold:
            alarms.append(name)
    for name in ('auditVerified', 'limiterAvailable', 'syntheticLogin'):
        if data.get(name) is not True:
            alarms.append(name)
    return sorted(set(alarms))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sample', required=True, type=Path)
    parser.add_argument('--limits', required=True, type=Path)
    parser.add_argument('--environment', required=True)
    args = parser.parse_args()
    try:
        if args.sample.stat().st_size > 4096 or args.limits.stat().st_size > 4096:
            raise ValueError('size')
        alarms = evaluate(json.loads(args.sample.read_text()), args.environment,
                          datetime.now(timezone.utc), json.loads(args.limits.read_text()))
    except (KeyError, OSError, TypeError, ValueError, OverflowError, AttributeError):
        alarms = ['sample_unavailable']
    for name in alarms:
        print('SankravIdentityOperationalAlarm', name, file=sys.stderr)
    if not alarms:
        print('SankravIdentityObservationOK')
    return int(bool(alarms))


if __name__ == '__main__':
    sys.exit(main())
