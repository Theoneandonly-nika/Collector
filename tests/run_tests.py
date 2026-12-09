#!/usr/bin/env python3
# Offline suite: no production logs, packets, journals or unit changes.
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = [
    ('conntrack/isip-network-monitor-collector.py', '--self-test'),
    ('conntrack/collector-lifecycle-test.py',),
    ('conntrack/rotation-regression-test.py',),
    ('conntrack/isip-network-monitor-maintenance.py', '--self-test'),
    ('conntrack/isip-network-monitor-status', '--self-test'),
    ('conntrack/isip-network-monitor-incidents', '--self-test'),
    ('evidence/tests.py',),
    ('evidence/search-tests.py',),
    ('evidence/maintenance.py', '--self-test'),
    ('tests/query_tests.py',),
]


def main():
    inventory = json.loads((ROOT/'CHECKSUMS.json').read_text())
    for name, expected in inventory.items():
        path = Path(name)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('unsafe inventory path')
        if hashlib.sha256((ROOT/path).read_bytes()).hexdigest() != expected:
            raise ValueError('source inventory mismatch: '+name)
    print('[PASS] Source inventory')
    for relative, *arguments in CHECKS:
        print('[TEST] '+relative, flush=True)
        subprocess.run([sys.executable, '-I', str(ROOT/relative)]+arguments,
                       check=True, timeout=90)
    print('[PASS] All offline tests finished. No runtime completeness guarantee.')


if __name__ == '__main__':
    main()
