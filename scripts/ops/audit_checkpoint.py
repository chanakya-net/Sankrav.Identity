"""Verify an externally retained operator checkpoint and issue the next one.

Run on a separately administered verifier with a read-only PG service and an
independent HMAC key. Store output in immutable storage outside the database.
The previous checkpoint must be the latest trusted one from that store.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys

QUERY = """
COPY (
 SELECT position,encode(sha256(convert_to(jsonb_build_array(
   position,id,actor_id,operator_name,action,detail,outcome,
   (extract(epoch FROM recorded)*1000000)::bigint)::text,'UTF8')),'hex'),(outcome='legacy')::int
 FROM admin.audit ORDER BY position
) TO STDOUT
"""


def mac(key, data):
    encoded = json.dumps(data, sort_keys=True, separators=(',', ':')).encode()
    return hmac.digest(key, encoded, 'sha256').hex()


def checkpoint(rows, environment, key, previous=None):
    if len(key) < 32 or not environment:
        raise ValueError('Missing environment or independent 256-bit key')
    if previous is not None:
        anchor = previous['anchor']
        if anchor['environment'] != environment or not hmac.compare_digest(mac(key, anchor), previous['mac']):
            raise ValueError('Untrusted checkpoint')
    chain = hashlib.sha256(('admin.audit.v1:' + environment).encode()).digest()
    last = legacy = count = 0
    matched = previous is None
    for raw in rows:
        position, digest, unsigned = raw.strip().split()
        pos = int(position)
        if pos <= last or len(digest) != 64 or unsigned not in ('0', '1'):
            raise ValueError(f'Invalid stream after {last}')
        chain = hashlib.sha256(chain + pos.to_bytes(8, 'big') + bytes.fromhex(digest) + unsigned.encode()).digest()
        legacy += int(unsigned)
        count += 1
        last = pos
        if previous and pos == anchor['position']:
            matched = hmac.compare_digest(chain.hex(), anchor['chain']) and count == anchor['rows']
            if not matched:
                raise ValueError(f'History changed through position {pos}')
    if not matched or not count:
        raise ValueError('Truncated or empty audit stream')
    data = dict(environment=environment, position=last, chain=chain.hex(), rows=count, legacy=legacy)
    return {'anchor': data, 'mac': mac(key, data)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--key-file', type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--previous', type=Path)
    source.add_argument('--bootstrap', action='store_true')
    args = parser.parse_args()
    previous = json.loads(args.previous.read_text()) if args.previous else None
    key = args.key_file.read_bytes()
    with subprocess.Popen(['psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-c', QUERY],
                          stdout=subprocess.PIPE, text=True,
                          env={**os.environ, 'PGOPTIONS': '-c default_transaction_read_only=on'}) as proc:
        result = checkpoint(proc.stdout, args.environment, key, previous)
        if proc.wait():
            raise RuntimeError('Audit stream failed')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        print('Audit checkpoint verification failed:', error, file=sys.stderr)
        sys.exit(1)
