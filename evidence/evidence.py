#!/usr/bin/env python3
#
# file: evidence.py
# revision history:
# 20261206 (NE): TCP control-packet and sanitized SSH outcome evidence.
# purpose: Add persistent arrival/reply and authentication evidence without
# altering HTTP filtering, SSH authentication or firewall decisions.
# Raw observer output, usernames, key fingerprints and payloads are not stored.
#
# Import only standard libraries.
import argparse
import collections
import datetime
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path('/var/log/isip-network-evidence')
BASES = ('packet-events.jsonl', 'ssh-events.jsonl', 'health.jsonl')
LIMIT = 32 * 1024 * 1024
BUDGET = 256 * 1024 * 1024
# IPv4 control flags are kernel-filtered. IPv6 direct TCP is filtered similarly;
# other IPv6 next-headers are delivered for decoding (including extension chains).
FILTER = ('(ip and tcp and (tcp[13] & 7 != 0)) or '
          '(ip6 and (ip6[6] != 6 or (ip6[53] & 7 != 0)))')
PACKET = re.compile(r'^(\d{1,20}\.\d{1,9})\s+(?:.*?\s)?IP6?\s+'
                    r'(\S+)\s+>\s+(\S+):\s+(?:.*?\s)?Flags\s+\[([FSRPAUEWC.]{1,10})\]')
SSH_RULES = (
    ('accepted', re.compile(r'^Accepted (publickey|password|keyboard-interactive(?:/pam)?) for .+ from (\S+) port (\d+)(?:\s|$)')),
    ('failed', re.compile(r'^Failed (publickey|password|keyboard-interactive(?:/pam)?) for .+ from (\S+) port (\d+)(?:\s|$)')),
    ('invalid_user', re.compile(r'^Invalid user .+ from (\S+) port (\d+)(?:\s|$)')),
    ('closed', re.compile(r'^Connection (?:closed|reset) by (?:authenticating user .+ |invalid user .+ |user .+ )?(\S+) port (\d+)(?:\s|$)')),
    ('disconnected', re.compile(r'^Disconnected from (?:authenticating user .+ |invalid user .+ |user .+ )?(\S+) port (\d+)(?:\s|$)')),
    ('connection', re.compile(r'^Connection from (\S+) port (\d+)(?:\s|$)')),
)



# tcpdump 4.9 emits one prefixed comma-separated line on SIGUSR1 and
# individual unprefixed lines at shutdown. Accept only complete numeric reports.
def packet_statistics(text):
    if not isinstance(text, str) or len(text) > 1024:
        return None
    text = text.strip()
    if text.startswith('tcpdump: '):
        text = text[len('tcpdump: '):]
    keys = {'captured': 'packet_capture_count',
            'received by filter': 'packet_filter_counter',
            'dropped by kernel': 'packet_kernel_drops'}
    result = {}
    for part in text.split(','):
        match = re.fullmatch(r'(\d{1,18}) packets? (captured|received by filter|dropped by kernel)', part.strip())
        if not match or keys[match.group(2)] in result:
            return None
        result[keys[match.group(2)]] = int(match.group(1))
    if len(result) != 1 and len(result) != 3:
        return None
    return result


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')


def address(value):
    if not isinstance(value, str) or len(value) > 100:
        raise ValueError('invalid address')
    # Interface scopes are not retained. Address-family identity remains intact.
    return str(ipaddress.ip_address(value.split('%', 1)[0]))


def endpoint(value):
    host, port = value.rsplit('.', 1)
    if not re.fullmatch(r'\d{1,5}', port) or not 0 <= int(port) <= 65535:
        raise ValueError('invalid endpoint')
    return address(host), int(port)


# Decode fixed header fields only; ignore trailing packet descriptions entirely.
def packet_record(line, addresses, run_id):
    match = PACKET.match(line)
    if not match:
        return None
    epoch, source, destination, flags = match.groups()
    if not math.isfinite(float(epoch)):
        raise ValueError('invalid timestamp')
    source, sport = endpoint(source)
    destination, dport = endpoint(destination)
    if not any(flag in flags for flag in 'SRF'):
        return None
    local_source, local_destination = source in addresses, destination in addresses
    if not local_source and not local_destination:
        return None
    direction = ('local' if local_source and local_destination else
                 'inbound' if local_destination else 'outbound')
    kind = ('RST' if 'R' in flags else 'SYN_ACK' if 'S' in flags and '.' in flags
            else 'SYN' if 'S' in flags else 'FIN')
    return {'schema': 'isip-packet-evidence-v1', 'run_id': run_id,
            'observed_at_utc': utc_now(), 'packet_time_unix': epoch,
            'source_ip': source, 'destination_ip': destination,
            'source_port': sport, 'destination_port': dport,
            'flags': flags, 'kind': kind, 'direction': direction}


# Require trusted journal source fields and retain no account/key/session text.
def ssh_record(row, run_id):
    if not isinstance(row, dict):
        raise ValueError('invalid journal object')
    if row.get('_SYSTEMD_UNIT') != 'sshd.service' or row.get('_COMM') != 'sshd':
        return None
    message = row.get('MESSAGE')
    cursor = row.get('__CURSOR')
    epoch = row.get('__REALTIME_TIMESTAMP')
    if (not isinstance(message, str) or len(message) > 16384
            or not isinstance(cursor, str) or len(cursor) > 2048
            or not re.fullmatch(r'[A-Za-z0-9;=:_-]+', cursor)
            or not isinstance(epoch, str) or not re.fullmatch(r'\d{1,20}', epoch)):
        raise ValueError('invalid journal fields')
    for outcome, rule in SSH_RULES:
        match = rule.match(message)
        if not match:
            continue
        fields = match.groups()
        method = fields[0] if outcome in ('accepted', 'failed') else None
        host, port = fields[-2:]
        if not 0 <= int(port) <= 65535:
            raise ValueError('invalid SSH port')
        return {'schema': 'isip-ssh-evidence-v1', 'run_id': run_id,
                'observed_at_utc': utc_now(),
                'event_time_unix_us': epoch,
                'event_id': hashlib.sha256(cursor.encode()).hexdigest(),
                'client_ip': address(host), 'client_port': int(port),
                'outcome': outcome, 'method': method}
    return None


def check_dir(path):
    item = path.lstat()
    if (not stat.S_ISDIR(item.st_mode) or item.st_uid or item.st_gid
            or stat.S_IMODE(item.st_mode) != 0o700):
        raise ValueError('private directory required')


def private_fd(path, create=False, uid=0, gid=0):
    fd = os.open(str(path), os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
                 | (os.O_CREAT if create else 0), 0o600)
    item = os.fstat(fd)
    if (not stat.S_ISREG(item.st_mode) or item.st_uid != uid or item.st_gid != gid
            or item.st_nlink != 1 or stat.S_IMODE(item.st_mode) != 0o600):
        os.close(fd)
        raise ValueError('unsafe private file')
    return fd


# Reopen active files under the maintenance lock and refuse over-budget writes.
class Writer:
    def __init__(self, root=ROOT, uid=0, gid=0, limit=LIMIT, budget=BUDGET):
        self.root, self.uid, self.gid = root, uid, gid
        self.limit, self.budget = limit, budget
        self.lock = private_fd(root / '.writer.lock', True, uid, gid)

    def close(self):
        os.close(self.lock)

    def append(self, name, row):
        if name not in BASES:
            raise ValueError('unrecognized evidence sink')
        data = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
        if len(data) > 4096:
            raise ValueError('oversized metadata record')
        deadline = time.monotonic() + 20
        while True:
            try:
                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError('evidence writer lock timed out')
                time.sleep(0.02)
        fd = None
        try:
            total = 0
            for path in self.root.iterdir():
                if path.name.startswith(BASES):
                    item = path.lstat()
                    if (not stat.S_ISREG(item.st_mode) or item.st_nlink != 1
                            or item.st_uid != self.uid or item.st_gid != self.gid
                            or stat.S_IMODE(item.st_mode) != 0o600):
                        raise ValueError('unsafe evidence object')
                    total += item.st_size
            fd = private_fd(self.root / name, True, self.uid, self.gid)
            size = os.fstat(fd).st_size
            if size + len(data) > self.limit or total + len(data) > self.budget:
                return False
            os.lseek(fd, 0, os.SEEK_END)
            try:
                view = data
                while view:
                    count = os.write(fd, view)
                    if count <= 0:
                        raise OSError('short write')
                    view = view[count:]
            except OSError:
                os.ftruncate(fd, size)
                raise
            return True
        finally:
            if fd is not None:
                os.close(fd)
            fcntl.flock(self.lock, fcntl.LOCK_UN)


def local_addresses():
    result = subprocess.run(['/usr/sbin/ip', '-j', 'address', 'show'],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
    if result.returncode:
        raise ValueError('address inventory failed')
    return {address(item['local']) for interface in json.loads(result.stdout)
            for item in interface.get('addr_info', []) if item.get('family') in ('inet', 'inet6')}


# Cursor state is private; event IDs allow duplicate recognition after a crash.
def read_cursor():
    try:
        fd = private_fd(ROOT / 'ssh.cursor')
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'r') as stream:
        value = stream.read(2049)
    if not re.fullmatch(r'[A-Za-z0-9;=:_-]{1,2048}', value):
        raise ValueError('invalid private cursor')
    return value


def save_cursor(value):
    if not value:
        return
    import tempfile
    fd, name = tempfile.mkstemp(prefix='.cursor-', dir=str(ROOT))
    try:
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        target = ROOT / 'ssh.cursor'
        if target.exists() or target.is_symlink():
            old = private_fd(target)
            os.close(old)
        os.replace(name, str(target))
    finally:
        if os.path.exists(name):
            os.unlink(name)


# Stop only child processes created by this collector.
def stop_child(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=3)


# Observe control packets and sanitized SSH events in a single supervised process.
def collect(seconds=None):
    if os.geteuid() != 0:
        raise ValueError('root required')
    check_dir(ROOT)
    singleton = private_fd(ROOT / '.collector.lock', True)
    fcntl.flock(singleton, fcntl.LOCK_EX | fcntl.LOCK_NB)
    sink = Writer(ROOT)
    children, buffers = {}, {}
    selector = selectors.DefaultSelector()
    counters = collections.Counter()
    run_id = uuid.uuid4().hex
    started = time.monotonic()
    stop, old_handlers = [False], {}
    addresses = set()
    cursor, saved = None, None
    packet_ready = False
    journal_seen = False
    failure = False

    def health(event):
        row = {'schema': 'isip-evidence-health-v1', 'event': event,
               'observed_at_utc': utc_now(), 'run_id': run_id, 'pid': os.getpid(),
               'packet_ready': packet_ready, 'journal_activity_seen': journal_seen,
               'counters': dict(counters)}
        if not sink.append('health.jsonl', row):
            counters['health_dropped_storage'] += 1
            stop[0] = True

    def launch(label, command):
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        children[label] = child
        for channel, stream in (('stdout', child.stdout), ('stderr', child.stderr)):
            flags = fcntl.fcntl(stream.fileno(), fcntl.F_GETFL)
            fcntl.fcntl(stream.fileno(), fcntl.F_SETFL, flags | os.O_NONBLOCK)
            selector.register(stream, selectors.EVENT_READ, (label, channel))
            buffers[stream.fileno()] = b''

    try:
        addresses = local_addresses()
        cursor = read_cursor()
        for signum in (signal.SIGTERM, signal.SIGINT):
            old_handlers[signum] = signal.signal(signum, lambda number, frame: stop.__setitem__(0, True))
        health('start')
        tcpdump = next((p for p in ('/usr/sbin/tcpdump', '/sbin/tcpdump') if Path(p).is_file()), None)
        if tcpdump is None:
            raise ValueError('tcpdump missing')
        # No -w/-A/-X: no raw packet file or payload dump is retained.
        launch('packet', [tcpdump, '-i', 'any', '-nn', '-tt', '-l', '-B', '8192', '-s', '128', FILTER])
        journal = ['/usr/bin/journalctl', '--no-pager', '--follow', '--no-tail', '-o', 'json',
                   '_SYSTEMD_UNIT=sshd.service', '_COMM=sshd']
        if cursor:
            # Invalid/expired resume must surface as failure, never silent clearance.
            journal += ['--after-cursor', cursor]
        else:
            journal += ['--since', '@' + str(int(time.time()) - 60)]
            counters['journal_initial_overlap_seconds'] = 60
        launch('ssh', journal)
        next_health, next_stats, next_addresses = started + 10, started + 30, started + 60
        while not stop[0] and (seconds is None or time.monotonic() - started < seconds):
            for label, child in children.items():
                if child.poll() is not None:
                    counters[label + '_unexpected_exit'] += 1
                    failure = True
                    stop[0] = True
            for key, mask in selector.select(timeout=0.5):
                label, channel = key.data
                fd = key.fileobj.fileno()
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                data = buffers[fd] + data
                parts = data.split(b'\n')
                buffers[fd] = parts.pop()
                if len(buffers[fd]) > 65536:
                    raise ValueError('observer line buffer overflow')
                for raw in parts:
                    if len(raw) > 65536:
                        counters[label + '_oversized_lines'] += 1
                        failure = True
                        continue
                    if channel == 'stderr':
                        text = raw.decode('ascii', errors='replace')
                        if label == 'packet':
                            if 'listening on ' in text:
                                packet_ready = True
                            elif 'dropped privs to ' in text or 'verbose output suppressed' in text:
                                pass
                            else:
                                stats = packet_statistics(text)
                                if stats is not None:
                                    for key_name, count in stats.items():
                                        counters[key_name] = max(counters[key_name], count)
                                    if 'packet_kernel_drops' in stats:
                                        counters['packet_stats_reports'] += 1
                                else:
                                    counters['packet_diagnostic_lines'] += 1
                        else:
                            counters['journal_diagnostic_lines'] += 1
                        continue
                    try:
                        text = raw.decode('utf-8')
                        if label == 'packet':
                            counters['packet_lines'] += 1
                            record = packet_record(text, addresses, run_id)
                            name = 'packet-events.jsonl'
                        else:
                            counters['journal_lines'] += 1
                            journal_seen = True
                            row = json.loads(text)
                            record = ssh_record(row, run_id)
                            name = 'ssh-events.jsonl'
                            value = row.get('__CURSOR')
                            if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9;=:_-]{1,2048}', value):
                                raise ValueError('invalid cursor')
                        if record is None:
                            if label == 'ssh':
                                cursor = value
                            if label == 'packet' and ('Flags [' in text or '[|tcp]' in text):
                                counters['packet_unparsed_control_lines'] += 1
                            counters[label + '_unclassified_or_outside_scope'] += 1
                            continue
                        if not sink.append(name, record):
                            counters[label + '_dropped_storage'] += 1
                            failure = True
                            stop[0] = True
                            break
                        else:
                            counters[label + '_stored'] += 1
                            if label == 'ssh':
                                cursor = value
                    except (UnicodeError, ValueError):
                        counters[label + '_rejected_lines'] += 1
                        failure = True
            now = time.monotonic()
            if now - started > 20 and not packet_ready:
                counters['packet_startup_not_confirmed'] += 1
                failure = True
                stop[0] = True
            if now >= next_addresses:
                addresses = local_addresses()
                next_addresses = now + 60
            if now >= next_stats and packet_ready:
                children['packet'].send_signal(signal.SIGUSR1)
                counters['packet_stats_requests'] += 1
                next_stats = now + 30
            if now >= next_health:
                if cursor != saved:
                    save_cursor(cursor)
                    saved = cursor
                health('heartbeat')
                next_health = now + 10
        # Child cleanup is bounded. Unread pipe records at shutdown remain possible.
        health('stop')
        if cursor != saved:
            save_cursor(cursor)
    finally:
        for child in children.values():
            stop_child(child)
            child.stdout.close()
            child.stderr.close()
        selector.close()
        sink.close()
        os.close(singleton)
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)
    print(json.dumps({'run_id': run_id, 'counters': dict(counters),
                      'raw_records_printed': False, 'shutdown_gap_possible': True}))
    return 2 if failure or counters['health_dropped_storage'] else 0


def main():
    parser = argparse.ArgumentParser(description='Private packet and SSH evidence')
    parser.add_argument('--duration', type=int)
    args = parser.parse_args()
    if args.duration is not None and not 1 <= args.duration <= 300:
        parser.error('duration must be 1 through 300 seconds')
    os.umask(0o077)
    try:
        return collect(args.duration)
    except (OSError, ValueError, subprocess.SubprocessError):
        print('REVIEW: evidence collection could not complete; raw diagnostics withheld.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

# end of file
