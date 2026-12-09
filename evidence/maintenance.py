#!/usr/bin/env python3
#
# file: maintenance.py
#
# revision history:
# 20261206 (NE): separate packet/SSH logs, 192 MiB pruning and 8 MiB rotation.
# 20261204 (NE): check rotation every minute with one-second timer accuracy.
# 20261204 (NE): retain up to 300 archives; prune toward 384 MiB.
# 20261204 (NE): align source formatting with the supplied ISIP helper.
# 20261204 (NE): read configuration without write access in the service sandbox.
# 20261204 (NE): standardize source layout and document maintenance steps.
# 20261204 (NE): private, coordinated rotation and archive expiry.
#
# purpose: Coordinate rotation, archive expiry and storage limits for
# private connection-monitoring logs without changing service access rules.
#
# Maintenance uses the collector's writer lock. Installation prepares files
# without starting services. Self-tests use disposable files only.
# Requires Python 3.6 or later; installation and maintenance require root.
#
# Import only standard libraries.
import argparse
import fcntl
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

# define private paths, retention settings and exact configuration templates
LOGS = Path('/var/log/isip-network-evidence')
STATE = Path('/var/lib/isip-network-evidence')
CONFIG = Path('/etc/isip-network-evidence/logrotate.conf')
PROGRAM = Path('/usr/local/libexec/isip-network-evidence/maintenance.py')
BASES = ('packet-events.jsonl', 'ssh-events.jsonl', 'health.jsonl')
AGE = 7 * 86400
STORAGE_TARGET = 192 * 1024 * 1024
EXPECTED = '''/var/log/isip-network-evidence/packet-events.jsonl
/var/log/isip-network-evidence/ssh-events.jsonl
/var/log/isip-network-evidence/health.jsonl
{
    daily
    rotate 300
    maxage 7
    maxsize 8M
    compress
    missingok
    ifempty
    create 0600 root root
}
'''

SERVICE = '''[Unit]
Description=ISIP packet and SSH log rotation and archive maintenance

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/usr/bin/python3 -I /usr/local/libexec/isip-network-evidence/maintenance.py --run
TimeoutStartSec=40
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ReadWritePaths=/var/log/isip-network-evidence /var/lib/isip-network-evidence
StandardOutput=journal
StandardError=journal
'''

TIMER = '''[Unit]
Description=Check ISIP packet and SSH log rotation and expiry every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
AccuracySec=1s
Unit=isip-network-evidence-maintenance.service

[Install]
WantedBy=timers.target
'''


# Reject directories with unexpected types, owners or write permissions.
def check_dir(path, private=False, uid=0, gid=0):
    s = path.lstat()
    if (not stat.S_ISDIR(s.st_mode) or s.st_uid != uid or s.st_gid != gid
            or stat.S_IMODE(s.st_mode) & 0o022
            or (private and stat.S_IMODE(s.st_mode) != 0o700)):
        raise ValueError('directory permission/type check failed')


# Open a private regular file without following a symbolic link.
def open_private(path, create=False, uid=0, gid=0, read_only=False):
    if read_only and create:
        raise ValueError('read-only access cannot create a file')
    access = os.O_RDONLY if read_only else os.O_RDWR
    fd = os.open(str(path), access | os.O_NOFOLLOW | os.O_NONBLOCK
                 | (os.O_CREAT if create else 0), 0o600)
    s = os.fstat(fd)
    if (not stat.S_ISREG(s.st_mode) or s.st_uid != uid or s.st_gid != gid
            or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1):
        os.close(fd)
        raise ValueError('private file permission/type check failed')
    return fd


# Classify only recognized active logs and numeric archive filenames.
def inspect_logs(root, uid=0, gid=0):
    active, archives = [], []
    for path in root.iterdir():
        if not path.name.startswith(BASES):
            continue
        s = path.lstat()
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != uid or s.st_gid != gid
                or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1):
            raise ValueError('unsafe log object')
        if path.name in BASES:
            active.append((path, s))
        elif any(
            re.fullmatch(re.escape(base) + r'\.[1-9]\d*(?:\.gz)?', path.name)
            for base in BASES
        ):
            archives.append((path, s))
        else:
            raise ValueError('unrecognized monitoring log filename')
    if {p.name for p, s in active} != set(BASES):
        raise ValueError('active monitoring logs missing')
    return active, archives


# Age applies to archive filesystem mtime. This is NOT per-event expiry.
# Budget pressure removes the oldest archives, potentially shortening history.
# Expire old archives, then reclaim archive space without truncating logs.
def prune(root, now, target=STORAGE_TARGET, uid=0, gid=0):
    active, archives = inspect_logs(root, uid, gid)
    removed_age = 0
    for path, info in archives:
        if info.st_mtime < now - AGE:
            path.unlink()
            removed_age += 1
    active, archives = inspect_logs(root, uid, gid)
    total = sum(s.st_size for p, s in active + archives)
    removed_budget = 0
    for path, info in sorted(archives, key=lambda item: item[1].st_mtime):
        if total <= target:
            break
        path.unlink()
        total -= info.st_size
        removed_budget += 1
    if total > target:
        raise ValueError('active files exceed maintenance storage target')
    return removed_age, removed_budget, total


# Check production directories and require the tested rotation policy.
def verify_layout():
    for path in (
        Path('/'), Path('/var'), Path('/var/log'),
        Path('/var/lib'), Path('/etc')
    ):
        check_dir(path)
    for path in (LOGS, STATE, CONFIG.parent):
        check_dir(path, True)
    fd = open_private(CONFIG, read_only=True)
    with os.fdopen(fd, 'r') as stream:
        if stream.read(16384) != EXPECTED:
            raise ValueError(
                'rotation configuration differs from tested policy'
            )
    inspect_logs(LOGS)


# Hold the writer lock while rotating and pruning private log archives.
def maintain():
    verify_layout()
    lock = open_private(LOGS / '.writer.lock', True)
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError('writer lock unavailable')
                time.sleep(0.02)
        active, archives = inspect_logs(LOGS)
        now = time.time()
        # Rotate active files that have been idle beyond the age rule.
        force = any(info.st_mtime < now - AGE for path, info in active)
        # Verify/create the separate state file before logrotate accesses it.
        state_path = STATE / 'logrotate.state'
        descriptor = open_private(state_path, True)
        try:
            if os.fstat(descriptor).st_size == 0:
                os.write(descriptor, b'logrotate state -- version 2\n')
                os.fsync(descriptor)
        finally:
            os.close(descriptor)
        args = ['/usr/sbin/logrotate', '--state', str(state_path)]
        if force:
            args.append('--force')
        args.append(str(CONFIG))
        process = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True
        )
        try:
            process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            # Stop compression children too, before releasing the writer lock.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=5)
            raise ValueError('rotation process group timed out')
        if process.returncode:
            raise ValueError('logrotate failed; raw diagnostics withheld')
        fd = open_private(state_path)
        os.close(fd)
        age, budget, total = prune(LOGS, now)
        print('PASS: rotation checked; expired_archives_removed={}; '
              'budget_archives_removed={}; known_log_bytes={}'.format(
                  age, budget, total
              ))
    finally:
        os.close(lock)


# Install matching program and unit files without starting services.
def install():
    # Require existing targets to match; never overwrite different content.
    for path in (Path('/'), Path('/etc'), Path('/etc/systemd'),
                 Path('/etc/systemd/system'), Path('/var'), Path('/var/lib'),
                 Path('/usr'), Path('/usr/local')):
        check_dir(path)
    directories = ((PROGRAM.parent, 0o755), (STATE, 0o700))
    targets = (
        (PROGRAM, Path(__file__).read_bytes(), 0o700),
        (Path('/etc/systemd/system/isip-network-evidence-maintenance.service'),
         SERVICE.encode(), 0o644),
        (Path('/etc/systemd/system/isip-network-evidence-maintenance.timer'),
         TIMER.encode(), 0o644),
    )
    for directory, mode in directories:
        if directory.exists() or directory.is_symlink():
            check_dir(directory, mode == 0o700)
    for path, content, mode in targets:
        if path.exists() or path.is_symlink():
            s = path.lstat()
            if (not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_gid != 0
                    or stat.S_IMODE(s.st_mode) != mode or s.st_nlink != 1
                    or path.read_bytes() != content):
                raise ValueError(
                    'existing installation target differs; nothing overwritten'
                )
    for directory, mode in directories:
        directory.mkdir(mode=mode, exist_ok=True)
        check_dir(directory, mode == 0o700)
    verify_layout()
    for path, content, mode in targets:
        try:
            fd = os.open(
                str(path),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                mode
            )
        except FileExistsError:
            continue
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
        print('CREATED:', path)
    print('PASS: files installed. No service or timer started.')


# Exercise expiry, storage limits and unsafe paths in disposable storage.
def self_test():
    os.umask(0o077)
    uid, gid = os.geteuid(), os.getegid()
    with tempfile.TemporaryDirectory(
        prefix='isip-maintenance-test.'
    ) as temporary:
        root = Path(temporary)
        # Configuration validation must not request filesystem write access.
        config = root / 'private.conf'
        config.write_text(EXPECTED)
        descriptor = open_private(
            config, uid=uid, gid=gid, read_only=True
        )
        try:
            flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
            assert flags & os.O_ACCMODE == os.O_RDONLY
            assert os.read(descriptor, 16384).decode() == EXPECTED
        finally:
            os.close(descriptor)
        print('[PASS] Configuration validation requests read-only access')
        for name in BASES:
            (root / name).write_bytes(b'active\n')
        now = time.time()
        high = root / (BASES[0] + '.300.gz')
        high.write_bytes(b'recent high numbered archive')
        prune(root, now, uid=uid, gid=gid)
        assert high.exists()
        high.unlink()
        print('[PASS] Archive 300 is recognized and preserved within budget')
        aged = root / (BASES[0] + '.1.gz')
        aged.write_bytes(b'expired')
        os.utime(str(aged), (now - AGE - 100, now - AGE - 100))
        recent = root / (BASES[0] + '.2.gz')
        recent.write_bytes(b'recent')
        age, budget, total = prune(root, now, uid=uid, gid=gid)
        assert age == 1 and not aged.exists() and recent.exists()
        print('[PASS] Independent archive-age expiry preserves recent files')
        age, budget, total = prune(root, now, target=21, uid=uid, gid=gid)
        assert budget == 1 and not recent.exists() and total == 21
        assert all((root / name).read_bytes() == b'active\n' for name in BASES)
        print('[PASS] Storage pruning removes archives without truncating '
              'active logs')
        try:
            prune(root, now, target=1, uid=uid, gid=gid)
        except ValueError:
            pass
        else:
            raise AssertionError('active over-budget condition not detected')
        print('[PASS] Active-file budget overflow reported')
        outside = root / 'untouched'
        outside.write_bytes(b'untouched')
        bad = root / (BASES[0] + '.3.gz')
        bad.symlink_to(outside)
        try:
            prune(root, now, uid=uid, gid=gid)
        except ValueError:
            pass
        else:
            raise AssertionError('symlink accepted')
        assert outside.read_bytes() == b'untouched'
        print('[PASS] Symlinks rejected; target unchanged')
    print('[PASS] Disposable self-tests finished; no production changes')


# Select one operation and report failures without disclosing raw records.
def main():
    parser = argparse.ArgumentParser(
        description='ISIP private monitoring-log maintenance'
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--self-test', action='store_true')
    group.add_argument('--install', action='store_true')
    group.add_argument('--run', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if os.geteuid() != 0:
        parser.error('installation and maintenance require root')
    os.umask(0o077)
    try:
        install() if args.install else maintain()
        return 0
    except (OSError, ValueError, subprocess.SubprocessError):
        print('REVIEW: maintenance/install could not complete safely. '
              'No raw log records or command diagnostics printed.',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

# end of file
