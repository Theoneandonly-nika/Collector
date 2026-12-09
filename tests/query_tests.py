#!/usr/bin/env python3
# file: integration-tests.py
# purpose: Disposable CLI, report privacy and installer transaction verification.
import collections
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import types

HERE = Path(__file__).resolve().parent.parent / 'evidence'


def load(name):
    spec = importlib.util.spec_from_file_location(name, str(HERE / (name + '.py')))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def main():
    os.umask(0o077)
    control = load('control')
    control.sys.stdin = type('Terminal', (), {'isatty': lambda self: True})()
    control.getpass.getpass = lambda prompt: '192.0.2.20'
    now = time.time()
    stamp = control.datetime.datetime.fromtimestamp(now, control.datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
    fixture = {
        'packet-events.jsonl': [{'observed_at_utc': stamp, 'source_ip': '192.0.2.20', 'source_port': 45000, 'destination_port': 22, 'kind': 'SYN'}],
        'ssh-events.jsonl': [{'observed_at_utc': stamp, 'event_time_unix_us': str(int(now*1000000)),
                             'client_ip': '192.0.2.20', 'client_port': 45000, 'event_id': 'a'*64, 'outcome': 'accepted'}]*2 +
                           [{'observed_at_utc': stamp, 'event_time_unix_us': '1000000',
                             'client_ip': '192.0.2.20', 'event_id': 'b'*64, 'outcome': 'failed'}],
        'connection-events.log': [{'observed_at_utc': stamp, 'source_ip': '192.0.2.20', 'state': 'ESTABLISHED'}],
    }
    def rows(root, base, coverage, **kwargs):
        coverage.update({'candidate_files': 1, 'files_read': 1})
        return iter(fixture[base])
    original_load = control.load
    @contextlib.contextmanager
    def index_state(lib):
        yield {}
    def indexed_rows(lib,root,base,coverage,cache,*args,**kwargs):
        coverage['inspection_complete'] = True
        return rows(root,base,coverage)
    fake_search = types.SimpleNamespace(index_state=index_state, rows=indexed_rows)
    control.load = lambda name: fake_search if name=='search' else original_load(name)
    report = control.peer(1, port=22)
    assert report['evidence']['ssh']['port_filter_applied'] is False
    control.load = original_load
    assert report['evidence']['ssh']['matching_event_counts'] == {'accepted': 1}
    assert report['evidence']['ssh']['coverage']['duplicate_ssh_ids_ignored'] == 1
    assert report['evidence']['packets']['matching_event_counts'] == {'from_peer_SYN': 1}
    assert '192.0.2.20' not in json.dumps(report)
    print('[PASS] Peer query excludes identifiers, deduplicates SSH and filters actual event time')

    health = {'schema': 'isip-evidence-health-v1', 'pid': 123,
              'run_id': 'a'*32, 'observed_at_utc': stamp,
              'packet_ready': True, 'journal_activity_seen': True,
              'counters': {'packet_stats_reports': 1}}
    control.unit = lambda name: {'MainPID': 123, 'NRestarts': 0, 'Result': 'success',
                                'ActiveState': 'active' if name != control.MAINTENANCE else 'inactive',
                                'SubState': 'waiting' if name == control.TIMER else 'running'}
    def health_rows(root, base, coverage, **kwargs):
        coverage.update({'candidate_files': 1, 'files_read': 1})
        return iter([health])
    control.rows = health_rows
    real_run = subprocess.run
    try:
        subprocess.run = lambda *args, **kwargs: type('Result', (), {'returncode': 0, 'stdout': b'{"status":"OBSERVED_HEALTHY"}'})()
        with tempfile.TemporaryDirectory() as temporary:
            control.LOGS = Path(temporary)
            assert control.status()['status'] == 'OBSERVED_HEALTHY'
            health['counters']['packet_kernel_drops'] = 3
            assert control.status()['status'] == 'REVIEW'
            assert control.incidents()['runs_with_findings']['a'*32]['packet_kernel_drops'] == 3
            health['counters'] = {}
            assert 'packet_loss_statistics_not_yet_observed' in control.status()['issues']
            health['observed_at_utc'] = '2000-01-01T00:00:00Z'
            assert 'stale_heartbeat_or_clock_change' in control.status()['issues']
    finally:
        subprocess.run = real_run
    print('[PASS] Healthy/degraded status, missing capture statistics, stale heartbeat and retained incidents')

    print('[PASS] Public query/status tests use fixtures only')


if __name__ == '__main__':
    main()
