#!/usr/bin/env python3
#
# file: control.py
# revision history:
# 20261206 (NE): integrate connection evidence into isip-wafctl administration.
# purpose: Fixed monitoring commands, identifier-free status, and a private
# peer query. This does not proxy SSH or alter web/firewall/authentication policy.
#
import argparse
import collections
import datetime
import fcntl
import getpass
import gzip
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import zlib

HERE = Path(__file__).resolve().parent
LOGS = Path('/var/log/isip-network-evidence')
ORIGINAL_LOGS = Path('/var/log/isip-network-monitor')
SERVICE = 'isip-network-evidence.service'
TIMER = 'isip-network-evidence-maintenance.timer'
MAINTENANCE = 'isip-network-evidence-maintenance.service'
OLD_SERVICE = 'isip-network-monitor-collector.service'


def load(name):
    path = HERE / (name + '.py')
    spec = importlib.util.spec_from_file_location('isip_' + name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixed_command(args, timeout=15):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if result.returncode:
        raise ValueError('monitoring command failed')
    return result.stdout


def unit(name):
    raw = fixed_command(['/usr/bin/systemctl', '--no-pager', 'show', name,
                         '--property=ActiveState,SubState,MainPID,NRestarts,Result'])
    values = dict(line.split('=', 1) for line in raw.decode('ascii').splitlines() if '=' in line)
    allowed = {'active', 'inactive', 'running', 'dead', 'waiting', 'failed',
               'activating', 'auto-restart', 'success', 'exit-code', 'signal',
               'timeout', 'resources', 'start-limit-hit', 'deactivating'}
    return {key: int(values[key]) if key in ('MainPID', 'NRestarts') and
            re.fullmatch(r'\d{1,15}', values.get(key, '')) else
            values.get(key) if values.get(key) in allowed else 'unverified'
            for key in ('ActiveState', 'SubState', 'MainPID', 'NRestarts', 'Result')}


def timestamp(value):
    for form in ('%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%SZ'):
        try:
            return datetime.datetime.strptime(value, form).replace(tzinfo=datetime.timezone.utc).timestamp()
        except (ValueError, TypeError):
            pass
    raise ValueError('invalid evidence timestamp')


# Snapshot sizes/inodes under the writer lock, then release it before reading.
def rows(root, base, coverage, max_bytes=128 * 1024 * 1024):
    lib = load('evidence')
    lib.check_dir(root)
    fd = lib.private_fd(root / '.writer.lock')
    candidates = []
    try:
        end = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise ValueError('evidence rotation busy')
                time.sleep(0.05)
        for path in root.iterdir():
            if re.fullmatch(re.escape(base) + r'(?:\.[1-9]\d*(?:\.gz)?)?', path.name):
                info = path.lstat()
                candidates.append((path, info.st_dev, info.st_ino, info.st_size))
    finally:
        os.close(fd)
    candidates.sort(key=lambda x: 0 if x[0].name == base else int(x[0].name[len(base)+1:].split('.')[0]))
    coverage['candidate_files'] = len(candidates)
    expanded, end = 0, time.monotonic() + 15
    for path, device, inode, size in candidates:
        if time.monotonic() >= end or expanded >= max_bytes:
            coverage['budget_reached'] += 1
            return
        try:
            fd = lib.private_fd(path)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (info.st_dev, info.st_ino) != (device, inode) or size > 32 * 1024 * 1024:
                    coverage['changed_or_oversized_files'] += 1
                    continue
                data = stream.read(size)
            limit = min(32 * 1024 * 1024, max_bytes - expanded)
            if path.name.endswith('.gz'):
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
                    data = compressed.read(limit + 1)
            if len(data) > limit:
                coverage['budget_reached'] += 1
                return
            expanded += len(data)
            coverage['files_read'] += 1
            for line in data.splitlines():
                if time.monotonic() >= end:
                    coverage['budget_reached'] += 1
                    return
                if not line.strip():
                    continue
                try:
                    if len(line) > 4096:
                        raise ValueError('oversized record')
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError('invalid record')
                    yield row
                except (ValueError, UnicodeError):
                    coverage['invalid_records'] += 1
        except (OSError, ValueError, EOFError, zlib.error):
            coverage['unread_files'] += 1
    coverage['expanded_bytes'] = expanded


def clean_counters(raw):
    # The writer only creates these fixed families; unknown keys are never echoed.
    keys = ('packet_lines', 'packet_stored', 'packet_dropped_storage',
            'packet_rejected_lines', 'packet_oversized_lines',
            'packet_unclassified_or_outside_scope', 'packet_unparsed_control_lines',
            'packet_startup_not_confirmed', 'packet_unexpected_exit',
            'packet_diagnostic_lines', 'packet_capture_count',
            'packet_filter_counter', 'packet_kernel_drops', 'packet_stats_requests',
            'packet_stats_reports',
            'journal_lines', 'ssh_stored', 'ssh_dropped_storage',
            'ssh_rejected_lines', 'ssh_oversized_lines', 'ssh_unexpected_exit',
            'ssh_unclassified_or_outside_scope', 'journal_diagnostic_lines',
            'journal_initial_overlap_seconds', 'health_dropped_storage')
    if not isinstance(raw, dict):
        raise ValueError('invalid counters')
    result = {}
    for key in keys:
        value = raw.get(key, 0)
        if type(value) is not int or not 0 <= value <= 10 ** 15:
            raise ValueError('invalid health counter')
        result[key] = value
    result['unknown_nonzero_counters'] = sum(key not in keys and value != 0 for key, value in raw.items())
    return result


def status():
    lib = load('evidence')
    state, timer, maintenance = unit(SERVICE), unit(TIMER), unit(MAINTENANCE)
    coverage = collections.Counter()
    health = list(rows(LOGS, 'health.jsonl', coverage, max_bytes=64 * 1024 * 1024))
    matches = [r for r in health if r.get('schema') == 'isip-evidence-health-v1'
               and r.get('pid') == state['MainPID']]
    issues = []
    summary = None
    if state['ActiveState'] != 'active' or state['SubState'] != 'running':
        issues.append('evidence_service_not_running')
    if matches:
        latest = max(matches, key=lambda r: timestamp(r.get('observed_at_utc')))
        age = time.time() - timestamp(latest.get('observed_at_utc'))
        counters = clean_counters(latest.get('counters'))
        run_id = latest.get('run_id')
        if not isinstance(run_id, str) or not re.fullmatch(r'[0-9a-f]{32}', run_id):
            raise ValueError('invalid health run ID')
        summary = {'age_seconds': round(age, 1), 'run_id': run_id,
                   'packet_ready': latest.get('packet_ready') is True,
                   'journal_activity_seen': latest.get('journal_activity_seen') is True,
                   'packet_loss_stats_observed': counters['packet_stats_reports'] > 0,
                   'counters': counters}
        if not summary['packet_loss_stats_observed']:
            issues.append('packet_loss_statistics_not_yet_observed')
        if age > 45 or age < -2:
            issues.append('stale_heartbeat_or_clock_change')
        if not summary['packet_ready']:
            issues.append('packet_observer_not_ready')
        for key, count in counters.items():
            if count and any(part in key for part in ('dropped', 'kernel_drops', 'rejected', 'oversized', 'unexpected_exit', 'diagnostic', 'unparsed', 'not_confirmed', 'unknown')):
                issues.append('current_run_observation_degraded')
                break
    else:
        issues.append('current_run_health_missing')
    if timer['ActiveState'] != 'active':
        issues.append('maintenance_timer_inactive')
    if maintenance['Result'] != 'success':
        issues.append('maintenance_result_requires_review')
    sizes = {}
    for path in LOGS.iterdir():
        if path.name.startswith(lib.BASES):
            fd = lib.private_fd(path)
            try:
                sizes[path.name] = os.fstat(fd).st_size
            finally:
                os.close(fd)
    total = sum(sizes.values())
    if total >= 192 * 1024 * 1024:
        issues.append('evidence_storage_pressure')
    if any(sizes.get(name, 0) >= 8 * 1024 * 1024 for name in lib.BASES):
        issues.append('rotation_due')
    if coverage.get('files_read') != coverage.get('candidate_files') or any(coverage.get(k) for k in ('budget_reached', 'invalid_records', 'changed_or_oversized_files', 'unread_files')):
        issues.append('health_history_inspection_incomplete')
    original = 'UNVERIFIED'
    try:
        value = subprocess.run(['/usr/local/sbin/isip-network-monitor-status'],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if value.returncode in (0, 1, 2) and len(value.stdout) < 65536:
            token = json.loads(value.stdout).get('status')
            if token in ('OBSERVED_HEALTHY', 'REVIEW', 'UNVERIFIED'):
                original = token
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    if original != 'OBSERVED_HEALTHY':
        issues.append('existing_conntrack_monitor_requires_review')
    return {'status': 'REVIEW' if issues else 'OBSERVED_HEALTHY', 'issues': issues,
            'existing_conntrack_status': original,
            'evidence_service': state, 'maintenance_timer': timer,
            'maintenance_service': maintenance, 'current_run': summary,
            'known_log_bytes': total, 'write_ceiling_bytes': lib.BUDGET,
            'active_guard_bytes': lib.LIMIT, 'health_coverage': dict(coverage),
            'limits': 'Control packets only; not every packet, firewall verdict, successful transfer or upstream visibility.'}


# Current IP is never accepted on the command line or printed in the report.
def peer(hours, minutes=None, port=None, scan_mib=128, scan_seconds=15):
    if not sys.stdin.isatty():
        raise ValueError('interactive terminal required')
    target = str(ipaddress.ip_address(getpass.getpass('Current peer IP (hidden): ').strip()))
    upper = time.time()
    cutoff = upper - (minutes*60 if minutes is not None else hours*3600)
    sections = {}
    search = load('search')
    lib = load('evidence')
    with search.index_state(lib) as cache:
        for name, root, base in [('packets', LOGS, 'packet-events.jsonl'),
                                 ('ssh', LOGS, 'ssh-events.jsonl'),
                                 ('conntrack', ORIGINAL_LOGS, 'connection-events.log')]:
            coverage, counts = collections.Counter(), collections.Counter()
            seen = set()
            for row in search.rows(lib, root, base, coverage, cache, cutoff, upper,
                                   max_bytes=scan_mib*1024*1024, seconds=scan_seconds):
                try:
                    if port is not None and name != 'ssh':
                        ports = [row.get('source_port'), row.get('destination_port')]
                        if port not in ports:
                            continue
                    event_time = (int(row.get('event_time_unix_us')) / 1000000
                                  if name == 'ssh' else timestamp(row.get('observed_at_utc')))
                    if event_time < cutoff:
                        continue
                    if name == 'ssh':
                        if row.get('client_ip') != target:
                            continue
                        event_id = row.get('event_id')
                        if not isinstance(event_id, str) or not re.fullmatch(r'[0-9a-f]{64}', event_id):
                            raise ValueError('invalid event ID')
                        if event_id in seen:
                            coverage['duplicate_ssh_ids_ignored'] += 1
                            continue
                        if len(seen) >= 100000:
                            coverage['dedup_budget_reached'] += 1
                            break
                        seen.add(event_id)
                        outcome = row.get('outcome')
                        if outcome in ('accepted', 'failed', 'invalid_user', 'closed', 'disconnected', 'connection'):
                            counts[outcome] += 1
                    elif row.get('source_ip') == target or row.get('destination_ip') == target:
                        if name == 'packets':
                            kind = row.get('kind')
                            if kind in ('SYN', 'SYN_ACK', 'RST', 'FIN'):
                                direction = 'from_peer' if row.get('source_ip') == target else 'to_peer'
                                counts[direction + '_' + kind] += 1
                        else:
                            state = row.get('state')
                            if state in ('SYN_SENT', 'SYN_RECV', 'ESTABLISHED', 'FIN_WAIT', 'CLOSE_WAIT', 'LAST_ACK', 'TIME_WAIT', 'CLOSE', 'NONE', 'LISTEN', 'SYN_SENT2'):
                                counts[state] += 1
                except (ValueError, TypeError):
                    coverage['invalid_records'] += 1
            sections[name] = {'matching_event_counts': dict(counts), 'coverage': dict(coverage)}
            if name == 'ssh':
                sections[name]['port_filter_applied'] = False
                sections[name]['scope'] = 'sshd journal events; local listening port not recorded'
            if coverage.get('dedup_budget_reached') or coverage.get('invalid_records'):
                sections[name]['coverage']['inspection_complete'] = False
    return {'peer': 'REDACTED', 'window_hours': hours if minutes is None else None,
            'window_minutes': minutes, 'port_filter': port, 'evidence': sections,
            'inspection_status': 'CANDIDATE_FILES_INSPECTED' if all(
                part['coverage'].get('inspection_complete') for part in sections.values()) else 'PARTIAL',
            'limits': ['Counts are events, not unique connections or people.',
                       'No match does not establish absence of packets or assign fault.',
                       'SSH authentication success is not a successful dataset transfer.',
                       'Budget/rotation gaps and expired logs limit retrospective coverage.']}



def build_index(scan_mib=128, scan_seconds=15):
    search, lib = load('search'), load('evidence')
    coverage = collections.Counter()
    with search.index_state(lib) as cache:
        for unused in search.rows(lib, ORIGINAL_LOGS, 'connection-events.log',
                                  coverage, cache, max_bytes=scan_mib*1024*1024,
                                  seconds=scan_seconds, index_only=True):
            pass
    return {'status': 'INDEX_PASS_COMPLETE' if coverage.get('inspection_complete') else 'PARTIAL',
            'coverage': dict(coverage),
            'limits': 'Caches fully inspected archive time ranges only; no addresses or event records. Repeat bounded passes if partial.'}


def incidents():
    coverage, runs = collections.Counter(), {}
    for row in rows(LOGS, 'health.jsonl', coverage, max_bytes=64 * 1024 * 1024):
        run_id = row.get('run_id')
        if not isinstance(run_id, str) or not re.fullmatch(r'[0-9a-f]{32}', run_id):
            coverage['invalid_records'] += 1
            continue
        counters = clean_counters(row.get('counters'))
        current = runs.setdefault(run_id, collections.Counter())
        for key, value in counters.items():
            current[key] = max(current[key], value)
    failures = {}
    for run_id, counters in runs.items():
        bad = {k: v for k, v in counters.items() if v and any(p in k for p in
               ('dropped', 'kernel_drops', 'rejected', 'oversized', 'unexpected_exit', 'diagnostic', 'unparsed', 'not_confirmed', 'unknown'))}
        if bad:
            failures[run_id] = bad
    return {'status': 'HISTORICAL_FINDINGS' if failures else 'NO_FINDINGS_IN_RETAINED_HEALTH',
            'runs_with_findings': failures, 'coverage': dict(coverage),
            'limits': 'Retained health only. Current health never clears earlier findings; missing records remain unverified.'}


def main():
    parser = argparse.ArgumentParser(description='isip-wafctl network administration')
    parser.add_argument('operation', choices=['status', 'incidents', 'peer', 'start', 'stop', 'enable', 'disable', 'self-test', 'pilot', 'index'])
    parser.add_argument('--hours', type=int, default=1)
    parser.add_argument('--seconds', type=int, default=30)
    parser.add_argument('--minutes', type=int)
    parser.add_argument('--port', type=int)
    parser.add_argument('--scan-mib', type=int, default=128)
    parser.add_argument('--scan-seconds', type=int, default=15)
    args = parser.parse_args()
    if not 1 <= args.hours <= 168 or not 1 <= args.seconds <= 300:
        parser.error('hours must be 1..168 and seconds 1..300')
    if ((args.minutes is not None and not 1 <= args.minutes <= 10080)
            or (args.port is not None and not 1 <= args.port <= 65535)
            or not 16 <= args.scan_mib <= 512 or not 1 <= args.scan_seconds <= 45):
        parser.error('invalid minutes, port or scan budget')
    try:
        if args.operation == 'self-test':
            for name in ('tests.py', 'search-tests.py'):
                if subprocess.call([sys.executable, '-I', str(HERE / name)]):
                    return 1
            return 0
        if os.geteuid() != 0:
            raise ValueError('administrator privileges required')
        if args.operation in ('status', 'incidents', 'peer', 'index'):
            if args.operation == 'status':
                result = status()
            elif args.operation == 'incidents':
                result = incidents()
            elif args.operation == 'index':
                result = build_index(args.scan_mib, args.scan_seconds)
            else:
                result = peer(args.hours, args.minutes, args.port,
                              args.scan_mib, args.scan_seconds)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1 if result.get('status') in ('REVIEW', 'HISTORICAL_FINDINGS', 'PARTIAL') or result.get('inspection_status') == 'PARTIAL' else 0
        if args.operation == 'pilot':
            return load('evidence').collect(args.seconds)
        actions = {
            'start': ['start', OLD_SERVICE, SERVICE],
            'stop': ['stop', SERVICE, OLD_SERVICE],
            'enable': ['enable', '--now', OLD_SERVICE, SERVICE, TIMER],
            # Keep expiry timers running after capture is disabled.
            'disable': ['disable', '--now', SERVICE, OLD_SERVICE],
        }
        fixed_command(['/usr/bin/systemctl'] + actions[args.operation], timeout=45)
        print('[PASS] Monitoring operation completed; HTTP/SSH access policy unchanged.')
        return 0
    except (OSError, ValueError, TypeError, EOFError, zlib.error, subprocess.SubprocessError):
        print(json.dumps({'status': 'UNVERIFIED', 'reason': 'Monitoring operation could not complete safely; raw details withheld.'}))
        return 2


if __name__ == '__main__':
    sys.exit(main())

# end of file
