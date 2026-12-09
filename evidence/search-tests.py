#!/usr/bin/env python3
# file: search-tests.py
# purpose: Content-index coverage, bounded progress and unsafe-file regressions.
import collections
import contextlib
import gzip
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, str(HERE/(name+'.py')))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    os.umask(0o077)
    search, evidence = load('search'), load('evidence')
    real_fd = evidence.private_fd
    lib = types.SimpleNamespace(
        LIMIT=evidence.LIMIT, check_dir=lambda root: None,
        private_fd=lambda path, create=False: real_fd(path, create, os.getuid(), os.getgid()))
    row = lambda stamp, **fields: dict(schema='isip-tcp-event-v1', observed_at_utc=stamp, **fields)
    def write(path, records, compressed=False):
        data = ''.join(json.dumps(record)+'\n' for record in records).encode()
        path.write_bytes(gzip.compress(data) if compressed else data)
        path.chmod(0o600)
    def scan(root, base, cache, **kwargs):
        coverage = collections.Counter()
        result = list(search.rows(lib, root, base, coverage, cache, **kwargs))
        return result, coverage
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary); logs=root/'logs';state=root/'state'
        logs.mkdir();state.mkdir()
        (logs/'.writer.lock').touch(mode=0o600)
        base='connection-events.log'
        active=logs/base
        write(active,[row('2026-12-09T12:00:00Z', source_ip='192.0.2.1')])
        for number in range(1,11):
            write(logs/(base+'.'+str(number)+'.gz'),
                  [row('2026-12-01T12:00:00Z',source_ip='192.0.2.1')]*5,True)
        cache={}
        records,partial=scan(logs,base,cache,max_bytes=1024,index_only=True)
        assert partial['budget_reached'] and not partial['inspection_complete']
        assert partial['expanded_bytes'] > 0 and cache
        while True:
            previous=len(cache)
            records,progress=scan(logs,base,cache,max_bytes=1024,index_only=True)
            if progress['inspection_complete']:break
            assert len(cache)>previous
        assert len(cache)==10
        cutoff=search.timestamp('2026-12-09T11:00:00Z')
        records,coverage=scan(logs,base,cache,cutoff=cutoff,max_bytes=256)
        assert len(records)==1 and coverage['inspection_complete']
        assert coverage['archives_excluded_by_verified_time_bounds']==10
        assert '192.0.2.1' not in json.dumps(cache)
        print('[PASS] Bounded index passes make progress; warm lookup excludes ten verified old archives')
        # Rename preserves identity, while replacement invalidates it.
        prior=logs/(base+'.1.gz');renamed=logs/(base+'.20.gz');prior.rename(renamed)
        records,coverage=scan(logs,base,cache,cutoff=cutoff,max_bytes=256)
        assert coverage['archives_excluded_by_verified_time_bounds']==10
        write(renamed,[row('2026-12-09T12:01:00Z', source_ip='192.0.2.1')],True)
        records,coverage=scan(logs,base,cache,cutoff=cutoff)
        assert len(records)==2
        print('[PASS] Rotation rename reuses identity; archive replacement invalidates stale bounds')
        # Nonmonotonic record times use full-file min/max, never first-record assumptions.
        write(renamed,[row('2026-12-01T00:00:00Z'),row('2026-12-09T12:02:00Z'),row('2026-12-02T00:00:00Z')],True)
        scan(logs,base,cache,index_only=True)
        records,coverage=scan(logs,base,cache,cutoff=cutoff)
        assert len(records)==2
        bad=logs/(base+'.21.gz');bad.write_bytes(gzip.compress(b'{bad}\n'));bad.chmod(0o600)
        records,coverage=scan(logs,base,cache,cutoff=cutoff)
        assert coverage['invalid_records'] and not coverage['inspection_complete']
        print('[PASS] Unordered times retain matching events; malformed records prevent clearance')
        # Index stores timestamps only, and private locking serializes updates.
        with search.index_state(lib,state) as saved:saved.update(cache)
        with search.index_state(lib,state) as saved:assert saved==cache
        assert '192.0.2.1' not in (state/'peer-index.json').read_text()
        assert (state/'peer-index.json').stat().st_mode & 0o777 == 0o600
        (logs/(base+'.22')).symlink_to(active)
        try:
            scan(logs,base,cache)
            raise AssertionError('symlink accepted')
        except (ValueError,OSError):pass
        print('[PASS] Private metadata-only index persistence and unsafe-object refusal')
    print('[PASS] Disposable archive fixtures only; no services or actual logs accessed')


if __name__=='__main__':
    main()
# end of file
