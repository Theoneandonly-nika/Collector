#!/usr/bin/env python3
#
# file: isip-network-monitor-collector.py
#
# revision history:
# 20261204 (NE): add rotation headroom after observed active-file guard exits.
# 20261204 (NE): explicit continuous mode for a supervised service.
# 20261204 (NE): raise total known-log write ceiling to 512 MiB.
# 20261204 (NE): use one event stream without unsupported family filtering.
# 20261204 (NE): align source formatting with the supplied ISIP helper.
# 20261204 (NE): standardize source layout and document collection steps.
# 20261204 (NE): bounded conntrack metadata pilot; no daemon installation.
#
# purpose: Observe TCP connection-state metadata using conntrack,
# retaining only validated metadata for connections to local services.
#
# Private writes are coordinated with log maintenance. Raw observer output
# and application contents are not retained. This program installs no services.
# Requires Python 3.6 or later; self-tests do not observe live traffic.
#
# Import only standard libraries.
import argparse
import collections
import datetime
import fcntl
import gzip
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time

# define private storage limits and the accepted connection-event schema
ROOT = Path('/var/log/isip-network-monitor')
LIMIT = 32 * 1024 * 1024
BUDGET = 512 * 1024 * 1024
STATES = ('SYN_SENT|SYN_RECV|ESTABLISHED|FIN_WAIT|CLOSE_WAIT|LAST_ACK|'
          'TIME_WAIT|CLOSE|LISTEN|NONE|SYN_SENT2')
HEADER = re.compile(r'^\[(\d+(?:\.\d+)?)\]\s+\[(NEW|UPDATE|DESTROY)\]'
                    r'\s+tcp\s+6\s+(?:\d+\s+)?(' + STATES + r')\s')
FIELDS = frozenset(('schema', 'event_time_unix', 'observed_at_utc', 'family',
                    'event', 'state', 'source_ip', 'destination_ip',
                    'source_port', 'destination_port', 'unreplied', 'assured'))


# Return an explicit UTC timestamp for each observation or health record.
def utc_now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat().replace('+00:00', 'Z')
    )


# Accept the expected conntrack structure and explicitly selected fields.
# Unrecognized input is counted, never written verbatim.
# Validate event framing, address families and original/reply tuples.
def parse_event(line, family='auto'):
    if len(line) > 8192 or '\n' in line or '\r' in line:
        raise ValueError('invalid event framing')
    match = HEADER.match(line)
    if not match:
        raise ValueError('unrecognized event header')
    pairs = re.findall(r'\b(src|dst|sport|dport)=(\S+)', line[match.end():])
    if [key for key, value in pairs] != ['src', 'dst', 'sport', 'dport'] * 2:
        raise ValueError('unrecognized tuples')
    original = dict(pairs[:4])
    reply = dict(pairs[4:])
    version = ipaddress.ip_address(original['src']).version
    detected_family = 'ipv4' if version == 4 else 'ipv6'
    if family not in ('auto', detected_family):
        raise ValueError('address family mismatch')
    for data in (original, reply):
        for key in ('src', 'dst'):
            address = ipaddress.ip_address(data[key])
            if address.version != version:
                raise ValueError('address family mismatch')
            data[key] = str(address)
        for key in ('sport', 'dport'):
            if not re.match(r'^\d{1,5}$', data[key]):
                raise ValueError('invalid port')
            data[key] = int(data[key])
            if not 0 <= data[key] <= 65535:
                raise ValueError('invalid port')
    return {
        'schema': 'isip-tcp-event-v1',
        'event_time_unix': match.group(1),
        'observed_at_utc': utc_now(),
        'family': detected_family,
        'event': match.group(2),
        'state': match.group(3),
        'source_ip': original['src'],
        'destination_ip': original['dst'],
        'source_port': original['sport'],
        'destination_port': original['dport'],
        'unreplied': '[UNREPLIED]' in line,
        'assured': '[ASSURED]' in line,
    }


# Require a private directory owned by the expected account and group.
def validate_dir(path, uid=0, gid=0):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or info.st_gid != gid or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('unsafe private directory')


# Reject unsafe files before permitting private metadata writes.
def private_fd(path, uid=0, gid=0, create=False):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT
    descriptor = os.open(str(path), flags, 0o600)
    info = os.fstat(descriptor)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
            or info.st_gid != gid or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        os.close(descriptor)
        raise ValueError('unsafe private file')
    return descriptor


# All future rotation/pruning must take the same exclusive writer lock.
# Reopening on each append avoids holding an archived/unlinked log descriptor.
# Keep connection metadata and health records within private storage limits.
class Sink:
    # Validate the private sink and open its shared rotation lock.
    def __init__(self, root, uid=0, gid=0, limit=LIMIT, budget=BUDGET):
        validate_dir(root, uid, gid)
        self.root, self.uid, self.gid = root, uid, gid
        self.limit, self.budget = limit, budget
        self.lock = private_fd(root / '.writer.lock', uid, gid, True)

    # Release the lock descriptor after writes have finished.
    def close(self):
        os.close(self.lock)

    # Append one bounded JSON record while holding the rotation lock.
    def append(self, name, record):
        if name not in ('connection-events.log', 'collector-health.log'):
            raise ValueError('unknown sink')
        content = (json.dumps(record, separators=(',', ':'), sort_keys=True)
                   + '\n').encode('utf-8')
        if len(content) > 4096:
            raise ValueError('oversized output record')
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError('writer lock timed out')
                time.sleep(0.02)
        descriptor = None
        try:
            total = 0
            for path in self.root.iterdir():
                if path.name.startswith(
                    ('connection-events.log', 'collector-health.log')
                ):
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError('unexpected log storage object')
                    total += info.st_size
            descriptor = private_fd(self.root / name, self.uid, self.gid)
            size = os.fstat(descriptor).st_size
            if (size + len(content) > self.limit
                    or total + len(content) > self.budget):
                return False
            os.lseek(descriptor, 0, os.SEEK_END)
            try:
                remaining = content
                while remaining:
                    count = os.write(descriptor, remaining)
                    if count <= 0:
                        raise OSError('short write')
                    remaining = remaining[count:]
            except OSError:
                os.ftruncate(descriptor, size)
                raise
            return True
        finally:
            if descriptor is not None:
                os.close(descriptor)
            fcntl.flock(self.lock, fcntl.LOCK_UN)


# Inventory local addresses without retaining raw command diagnostics.
def local_addresses():
    result = subprocess.run(['/usr/sbin/ip', '-j', 'address', 'show'],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=8)
    if result.returncode:
        raise ValueError('local address inventory failed')
    values = set()
    for interface in json.loads(result.stdout):
        for info in interface.get('addr_info', []):
            if info.get('family') in ('inet', 'inet6'):
                values.add(str(ipaddress.ip_address(info['local'])))
    if not values:
        raise ValueError('empty local address inventory')
    return values


# Keep event-mode arguments compatible with conntrack 1.4.4.
# Event mode supplies both families; validate the family in each event tuple.
def observer_command(port):
    args = ['/usr/sbin/conntrack', '-E', '-p', 'tcp', '-o', 'timestamp']
    if port is not None:
        args += ['--dport', str(port)]
    return args


# Observe local-destination TCP events until the deadline or a stop signal.
def run_pilot(seconds, port):
    if os.geteuid() != 0:
        raise ValueError('pilot requires root')
    if seconds is not None and not 1 <= seconds <= 300:
        raise ValueError('pilot duration must be 1 through 300 seconds')
    os.umask(0o077)
    for parent in (Path('/'), Path('/var'), Path('/var/log')):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise ValueError('unsafe log ancestor')
    validate_dir(ROOT)
    singleton = private_fd(ROOT / '.collector.lock', create=True)
    sink = None
    processes = []
    selector = selectors.DefaultSelector()
    counters = collections.Counter()
    buffers = {}
    discarding = set()
    stop = [False]
    old_handlers = {}
    failed = False
    try:
        fcntl.flock(singleton, fcntl.LOCK_EX | fcntl.LOCK_NB)
        sink = Sink(ROOT)
        addresses = local_addresses()
        for name in ('connection-events.log', 'collector-health.log'):
            descriptor = private_fd(ROOT / name)
            os.close(descriptor)

        # Store aggregate collector health without client identifiers.
        def health(event):
            record = {'schema': 'isip-monitor-health-v1',
                      'time_utc': utc_now(),
                      'event': event, 'counters': dict(counters),
                      'scope': 'local-destination-tcp', 'port': port,
                      'mode': ('continuous' if seconds is None
                               else 'bounded-pilot'),
                      'address_inventory': 'startup-only'}
            if not sink.append('collector-health.log', record):
                counters['health_records_not_stored'] += 1
                if seconds is None:
                    stop[0] = True
                print('REVIEW: health record not stored; '
                      'storage limit reached.',
                      file=sys.stderr, flush=True)

        prefix = 'collector' if seconds is None else 'pilot'
        health(prefix + '_start')
        # Use one observer to avoid unsupported options and duplicate events.
        process = subprocess.Popen(
            observer_command(port), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0
        )
        processes.append(('combined', process))
        for channel, pipe in (
            ('events', process.stdout), ('diagnostics', process.stderr)
        ):
            flags = fcntl.fcntl(pipe.fileno(), fcntl.F_GETFL)
            fcntl.fcntl(
                pipe.fileno(), fcntl.F_SETFL, flags | os.O_NONBLOCK
            )
            selector.register(
                pipe, selectors.EVENT_READ, ('combined', channel)
            )
            buffers[pipe.fileno()] = b''

        # Request normal cleanup when an operator or service sends a signal.
        def request_stop(signum, frame):
            stop[0] = True

        for signum in (signal.SIGINT, signal.SIGTERM):
            old_handlers[signum] = signal.signal(signum, request_stop)
        deadline = None if seconds is None else time.monotonic() + seconds
        next_health = time.monotonic() + 10
        while not stop[0] and (deadline is None or time.monotonic() < deadline):
            for family, process in processes:
                if process.poll() is not None:
                    counters[family + '_observer_unexpected_exit'] += 1
                    counters[family + '_observer_exit_code'] = process.returncode
                    failed = True
                    stop[0] = True
            for key, mask in selector.select(timeout=0.5):
                family, channel = key.data
                fd = key.fileobj.fileno()
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if fd in discarding:
                    ending = chunk.find(b'\n')
                    if ending == -1:
                        continue
                    discarding.remove(fd)
                    chunk = chunk[ending + 1:]
                data = buffers[fd] + chunk
                parts = data.split(b'\n')
                buffers[fd] = parts.pop()
                if len(buffers[fd]) > 8192:
                    buffers[fd] = b''
                    discarding.add(fd)
                    counters['oversized_input_lines'] += 1
                for line in parts:
                    if len(line) > 8192:
                        counters['oversized_input_lines'] += 1
                        continue
                    if channel == 'diagnostics':
                        counters[family + '_diagnostic_lines'] += 1
                        if b'Illegal option' in line:
                            counters['observer_option_errors'] += 1
                        if (b'Operation not permitted' in line
                                or b'Permission denied' in line):
                            counters['observer_permission_errors'] += 1
                        if (b'No buffer space available' in line
                                or b'ENOBUFS' in line):
                            counters['netlink_loss_notifications'] += 1
                            failed = True
                            if seconds is None:
                                stop[0] = True
                        continue
                    counters['input_event_lines'] += 1
                    try:
                        event = parse_event(line.decode('ascii'))
                    except (ValueError, UnicodeError):
                        counters['rejected_event_lines'] += 1
                        continue
                    if event['destination_ip'] not in addresses:
                        counters['outside_local_scope'] += 1
                        continue
                    if port is not None and event['destination_port'] != port:
                        counters['outside_port_scope'] += 1
                        continue
                    if sink.append('connection-events.log', event):
                        counters['stored_events'] += 1
                        counters['stored_' + event['family'] + '_events'] += 1
                    else:
                        counters['events_dropped_storage_limit'] += 1
                        if seconds is None:
                            stop[0] = True
            if time.monotonic() >= next_health:
                health(prefix + '_heartbeat')
                next_health = time.monotonic() + 10
        health(prefix + '_stop')
    finally:
        for family, process in processes:
            if process.poll() is None:
                process.terminate()
        for family, process in processes:
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            for pipe in (process.stdout, process.stderr):
                pipe.close()
        selector.close()
        if sink is not None:
            sink.close()
        os.close(singleton)
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)
    print(json.dumps({'pilot_finished': seconds is not None,
                      'continuous_stopped': seconds is None,
                      'counters': dict(counters),
                      'identifiers_omitted_from_console': True,
                      'unread_shutdown_events_possible': True}, indent=2))
    if (failed or counters['rejected_event_lines']
            or counters['events_dropped_storage_limit']
            or counters['health_records_not_stored']):
        return 2
    return 0


# Check parsing and private file handling without observing live traffic.
def self_test():
    template = ('[1796358323.411804] [UPDATE] tcp 6 432000 ESTABLISHED '
                'src=192.0.2.4 dst=192.0.2.10 sport=34650 dport=22 '
                'src=192.0.2.10 dst=192.0.2.4 sport=22 dport=34650 [ASSURED]')
    event = parse_event(template + ' cookie=SECRET path=/PRIVATE', 'ipv4')
    assert set(event) == FIELDS
    assert ('SECRET' not in json.dumps(event)
            and 'PRIVATE' not in json.dumps(event))
    assert (event['source_ip'] == '192.0.2.4'
            and event['destination_port'] == 22)
    print('[PASS] IPv4 parser and field allowlist; extra text not retained')
    v6 = (
        template.replace('192.0.2.4', '2001:db8::4')
        .replace('192.0.2.10', '2001:db8::10')
    )
    assert parse_event(v6, 'ipv6')['source_ip'] == '2001:db8::4'
    print('[PASS] IPv6 parser')
    assert parse_event(template)['family'] == 'ipv4'
    assert parse_event(v6)['family'] == 'ipv6'
    for port in (None, 22):
        command = observer_command(port)
        assert '-f' not in command and '--family' not in command
        assert command.count('-E') == 1
    assert observer_command(22)[-2:] == ['--dport', '22']
    print('[PASS] Mixed-family events and conntrack 1.4.4 event arguments')
    assert parse_event(
        template.replace('432000 ESTABLISHED', 'TIME_WAIT')
        .replace('[UPDATE]', '[DESTROY]'), 'ipv4'
    )['event'] == 'DESTROY'
    for bad in (
        'garbage', template + '\nINJECTION',
        template.replace('dport=22 ', 'dport=99999 '),
        template.replace('192.0.2.4', 'not-an-address'), 'x' * 8193
    ):
        try:
            parse_event(bad, 'ipv4')
        except ValueError:
            pass
        else:
            raise AssertionError('invalid event accepted')
    print('[PASS] DESTROY format; malformed events, bad ports and '
          'injection rejected')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(
        prefix='isip-collector-test.'
    ) as temporary:
        root = Path(temporary)
        for name in ('connection-events.log', 'collector-health.log'):
            (root / name).touch(mode=0o600)
        sink = Sink(root, os.geteuid(), os.getegid(), limit=2048, budget=4096)
        try:
            assert sink.append('connection-events.log', event)
            active = root / 'connection-events.log'
            old = root / 'connection-events.log.1'
            active.rename(old)
            active.touch(mode=0o600)
            assert sink.append('connection-events.log', event)
            assert old.read_bytes().count(b'\n') == 1
            assert active.read_bytes().count(b'\n') == 1
            print('[PASS] Writer reopens the active path after rotation')
            with gzip.open(
                str(root / 'connection-events.log.2.gz'), 'wb'
            ) as stream:
                stream.write(b'test archive')
            count = 0
            while sink.append('connection-events.log', event):
                count += 1
                assert count < 100
            assert active.stat().st_size <= 2048
            print('[PASS] File size guard stops additional records')
            budget_sink = Sink(root, os.geteuid(), os.getegid(),
                               limit=100000, budget=1)
            try:
                assert not budget_sink.append(
                    'collector-health.log', {'test': True}
                )
            finally:
                budget_sink.close()
            print('[PASS] Directory storage budget prevents additional writes')
            active.unlink()
            outside = root / 'untouched'
            outside.write_text('must remain intact')
            active.symlink_to(outside)
            try:
                sink.append('connection-events.log', event)
            except (OSError, ValueError):
                pass
            else:
                raise AssertionError('symlink accepted')
            assert outside.read_text() == 'must remain intact'
            print('[PASS] Symlink target rejected without modification')
        finally:
            sink.close()
    print('[PASS] Disposable self-tests complete; '
          'no network observation performed')


# Validate the requested pilot scope or run unprivileged self-tests.
def main():
    parser = argparse.ArgumentParser(
        description='TCP metadata collector; explicit continuous mode available'
    )
    parser.add_argument('--self-test', action='store_true')
    lifetime = parser.add_mutually_exclusive_group()
    lifetime.add_argument('--duration', type=int, default=None)
    lifetime.add_argument('--continuous', action='store_true')
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument('--port', type=int, default=None)
    scope.add_argument('--all-tcp', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    port = None if args.all_tcp else (22 if args.port is None else args.port)
    if port is not None and not 1 <= port <= 65535:
        parser.error('port must be 1 through 65535')
    try:
        seconds = (None if args.continuous else
                   (30 if args.duration is None else args.duration))
        return run_pilot(seconds, port)
    except (OSError, ValueError, subprocess.SubprocessError):
        print('STOP: collector could not complete safely; '
              'no raw diagnostics printed.',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

# end of file
