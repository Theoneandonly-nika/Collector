#!/usr/bin/env python3
# file: search.py
# purpose: Bounded archive scanning and content-verified timestamp-range cache.
# Index records contain file identity/time ranges only, never peer addresses.
import collections
import contextlib
import datetime
import fcntl
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
import zlib

STATE = Path('/var/lib/isip-network-evidence')
INDEX_LIMIT = 512 * 1024
INDEX_ENTRIES = 2000
SCHEMAS = {'connection-events.log': 'isip-tcp-event-v1',
           'packet-events.jsonl': 'isip-packet-evidence-v1',
           'ssh-events.jsonl': 'isip-ssh-evidence-v1'}
TIME = re.compile(r'^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z$')


def timestamp(value):
    match = TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError('invalid UTC timestamp')
    values = [int(part) for part in match.groups()[:6]]
    micros = int((match.group(7) or '').ljust(6, '0') or '0')
    return datetime.datetime(*values, microsecond=micros,
                             tzinfo=datetime.timezone.utc).timestamp()


def key_for(root, base, info):
    identity = [str(root), base, info.st_dev, info.st_ino,
                info.st_size, info.st_mtime_ns]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


@contextlib.contextmanager
def index_state(lib, state=STATE):
    lib.check_dir(state)
    lock = lib.private_fd(state/'peer-index.lock', True)
    cache = {}
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = state/'peer-index.json'
        if path.exists() or path.is_symlink():
            fd = lib.private_fd(path)
            with os.fdopen(fd, 'rb') as stream:
                body = stream.read(INDEX_LIMIT + 1)
            if len(body) > INDEX_LIMIT:
                raise ValueError('oversized index')
            data = json.loads(body)
            if data.get('schema') != 'isip-archive-time-index-v1':
                raise ValueError('unknown index schema')
            cache = data.get('entries')
            if not isinstance(cache, dict) or len(cache) > INDEX_ENTRIES:
                raise ValueError('invalid index')
            for key, entry in cache.items():
                if (not re.fullmatch(r'[0-9a-f]{64}', key)
                        or not isinstance(entry, list) or len(entry) != 2
                        or any(type(v) not in (int, float) or not math.isfinite(v) for v in entry)
                        or entry[0] > entry[1]):
                    raise ValueError('invalid index entry')
        try:
            yield cache
        finally:
            # Entries invalidated by rotation/replacement are harmless misses.
            # Bound storage by retaining the most recently inserted identities.
            if len(cache) > INDEX_ENTRIES:
                cache = dict(list(cache.items())[-INDEX_ENTRIES:])
            body = (json.dumps({'schema': 'isip-archive-time-index-v1',
                                'entries': cache}, separators=(',', ':'))+'\n').encode()
            if len(body) > INDEX_LIMIT:
                raise ValueError('index storage limit')
            fd, temporary = tempfile.mkstemp(prefix='.peer-index-', dir=str(state))
            try:
                with os.fdopen(fd, 'wb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(body)
                    stream.flush()
                    os.fsync(stream.fileno())
                # Recheck existing destination before replacement.
                if path.exists() or path.is_symlink():
                    fd = lib.private_fd(path)
                    os.close(fd)
                os.replace(temporary, str(path))
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
    finally:
        os.close(lock)


def rows(lib, root, base, coverage, cache, cutoff=None, upper=None,
         max_bytes=128*1024*1024, seconds=15, index_only=False):
    lib.check_dir(root)
    lock = lib.private_fd(root/'.writer.lock')
    candidates = []
    try:
        deadline = time.monotonic()+2
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError('log rotation busy')
                time.sleep(.05)
        for path in root.iterdir():
            if re.fullmatch(re.escape(base)+r'(?:\.[1-9]\d*(?:\.gz)?)?', path.name):
                info = path.lstat()
                # Validate all candidate objects, including cache hits.
                fd = lib.private_fd(path)
                os.close(fd)
                candidates.append((path, info))
    finally:
        os.close(lock)
    candidates.sort(key=lambda pair: 0 if pair[0].name == base else
                    int(pair[0].name[len(base)+1:].split('.')[0]))
    coverage['candidate_files'] = len(candidates)
    if not any(path.name == base for path, unused in candidates):
        coverage['missing_active_file'] = 1
    coverage['expanded_bytes'] = 0
    end = time.monotonic()+seconds
    for path, info in candidates:
        active = path.name == base
        key = key_for(root, base, info)
        bounds = cache.get(key) if not active else None
        # Cached files are skipped only from complete content inspection.
        if bounds is not None:
            if index_only:
                coverage['already_indexed_archives'] += 1
                continue
            if (cutoff is not None and bounds[1] < cutoff) or (upper is not None and bounds[0] > upper):
                coverage['archives_excluded_by_verified_time_bounds'] += 1
                continue
        if time.monotonic() >= end or coverage['expanded_bytes'] >= max_bytes:
            coverage['budget_reached'] += 1
            break
        try:
            fd = lib.private_fd(path)
            with os.fdopen(fd, 'rb') as stream:
                current = os.fstat(stream.fileno())
                if key_for(root, base, current) != key or info.st_size > lib.LIMIT:
                    coverage['changed_or_oversized_files'] += 1
                    continue
                data = stream.read(info.st_size)
            limit = min(lib.LIMIT, max_bytes-coverage['expanded_bytes'])
            if path.name.endswith('.gz'):
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
                    data = compressed.read(limit+1)
            coverage['expanded_bytes'] += min(len(data), limit)
            if len(data) > limit:
                coverage['budget_reached'] += 1
                break
            complete = True
            low, high = None, None
            if data and not data.endswith(b'\n'):
                coverage['incomplete_tail_files'] += 1
                complete = False
            for line in data.splitlines():
                if time.monotonic() >= end:
                    coverage['budget_reached'] += 1
                    complete = False
                    break
                if not line.strip():
                    continue
                try:
                    if len(line) > 4096:
                        raise ValueError('oversized record')
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError('invalid record')
                    if row.get('schema') != SCHEMAS.get(base):
                        raise ValueError('unexpected event schema')
                    observed = timestamp(row.get('observed_at_utc'))
                    # SSH uses actual event time; conntrack/packet use observation time.
                    if base == 'ssh-events.jsonl':
                        raw = row.get('event_time_unix_us')
                        if not isinstance(raw, str) or not re.fullmatch(r'\d{1,20}', raw):
                            raise ValueError('invalid SSH timestamp')
                        observed = int(raw)/1000000
                    low = observed if low is None else min(low, observed)
                    high = observed if high is None else max(high, observed)
                    if not index_only and (cutoff is None or observed >= cutoff) and (upper is None or observed <= upper):
                        yield row
                except (ValueError, TypeError, UnicodeError):
                    coverage['invalid_records'] += 1
                    complete = False
            if not complete and coverage.get('budget_reached'):
                break
            coverage['files_read'] += 1
            if complete and not active and low is not None:
                if key_for(root, base, path.lstat()) == key:
                    cache[key] = [low, high]
                    coverage['archives_indexed'] += 1
                else:
                    coverage['changed_during_inspection'] += 1
        except (OSError, ValueError, EOFError, zlib.error):
            coverage['unread_files'] += 1
    coverage['files_accounted_for'] = (coverage.get('files_read', 0)
        + coverage.get('already_indexed_archives', 0)
        + coverage.get('archives_excluded_by_verified_time_bounds', 0))
    errors = ('missing_active_file', 'budget_reached', 'invalid_records', 'incomplete_tail_files',
              'changed_or_oversized_files', 'changed_during_inspection', 'unread_files')
    coverage['inspection_complete'] = (coverage['files_accounted_for'] == len(candidates)
                                      and not any(coverage.get(k) for k in errors))

# end of file
