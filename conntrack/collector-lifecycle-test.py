#!/usr/bin/env python3
#
# file: monitoring-07-observer-test.py
#
# revision history:
# 20261204 (NE): exercise mixed-family events and observer startup failures.
#
# purpose: Test the bounded collector with disposable subprocess fixtures.
# No real conntrack process, network traffic or production log is used.
# Identity and ancestor adapters permit unprivileged fixture execution.
#
# Import only standard libraries.
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import types


# Substitute only the root identity check; delegate other OS operations.
class IdentityAdapter:
    def __getattr__(self, name):
        return getattr(os, name)

    def geteuid(self):
        return 0


# Provide trusted ancestor metadata without modifying actual system paths.
class FixturePath(type(Path())):
    def lstat(self):
        if str(self) in ('/', '/var', '/var/log'):
            return types.SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o755, st_uid=0
            )
        return super().lstat()


# Run one fake observer through the collector's real pipe and file handling.
def exercise(module, reject, continuous=False):
    uid, gid = os.geteuid(), os.getegid()
    original_fd, original_dir = module.private_fd, module.validate_dir
    original_os, original_path = module.os, module.Path
    original_addresses = module.local_addresses
    original_root = module.ROOT
    original_popen = module.subprocess.Popen
    children = []
    module.os, module.Path = IdentityAdapter(), FixturePath
    module.private_fd = lambda path, uid=0, gid=0, create=False: original_fd(
        path, os.geteuid(), os.getegid(), create
    )
    module.validate_dir = lambda path, uid=0, gid=0: original_dir(
        path, os.geteuid(), os.getegid()
    )
    try:
        with tempfile.TemporaryDirectory(
            prefix='isip-observer-test.'
        ) as temporary:
            root = Path(temporary)
            module.ROOT = root
            for name in ('connection-events.log', 'collector-health.log'):
                (root / name).touch(mode=0o600)
            fake = root / 'fake_observer.py'
            fake.write_text('''import sys,time,os,signal
if '-f' in sys.argv or '--family' in sys.argv:
    print("Illegal option `--family' with this command",file=sys.stderr)
    print('Try conntrack --help',file=sys.stderr)
    sys.exit(2)
for src,dst in [('192.0.2.4','192.0.2.10'),
                ('2001:db8::4','2001:db8::10')]:
    print('[1796358323.411804] [UPDATE] tcp 6 432000 ESTABLISHED '
          'src=%s dst=%s sport=12345 dport=22 '
          'src=%s dst=%s sport=22 dport=12345 [ASSURED]'
          % (src,dst,dst,src),flush=True)
if '--fixture-continuous' in sys.argv:
    time.sleep(0.2)
    os.kill(os.getppid(), signal.SIGTERM)
time.sleep(30)
''')
            module.local_addresses = lambda: {
                '192.0.2.10', '2001:db8::10'
            }

            # Make the fixture reject the formerly used command when requested.
            def launch(args, **kwargs):
                tail = args[1:] + (['-f', 'ipv4'] if reject else [])
                if continuous:
                    tail += ['--fixture-continuous']
                child = original_popen(
                    [sys.executable, str(fake)] + tail, **kwargs
                )
                children.append(child)
                return child

            module.subprocess.Popen = launch
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = module.run_pilot(None if continuous else 1, 22)
            summary = json.loads(output.getvalue())
            events = [json.loads(line) for line in
                      (root / 'connection-events.log').read_text().splitlines()]
            assert len(children) == 1
            assert all(child.poll() is not None for child in children)
            assert '192.0.2.' not in output.getvalue()
            assert '2001:db8' not in output.getvalue()
            if reject:
                assert code == 2 and not events
                assert summary['counters']['observer_option_errors'] == 1
                assert summary['counters']['combined_observer_exit_code'] == 2
                print('[PASS] Unsupported observer option is a reported failure')
            else:
                assert code == 0 and len(events) == 2
                if continuous:
                    assert summary['continuous_stopped'] is True
                    health = (root / 'collector-health.log').read_text()
                    assert 'collector_stop' in health
                    print('[PASS] Continuous SIGTERM stop and observer cleanup')
                assert {event['family'] for event in events} == {'ipv4', 'ipv6'}
                print('[PASS] One observer stores both families without duplicates')
            print('[PASS] Child cleanup and identifier-free console summary')
    finally:
        module.subprocess.Popen = original_popen
        module.private_fd, module.validate_dir = original_fd, original_dir
        module.os, module.Path = original_os, original_path
        module.local_addresses = original_addresses
        module.ROOT = original_root
        for child in children:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)


# Load the adjacent collector and exercise success and startup-error cases.
def main():
    os.umask(0o077)
    path = Path(__file__).with_name('isip-network-monitor-collector.py')
    spec = importlib.util.spec_from_file_location('collector_fixture', str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    exercise(module, False)
    exercise(module, True)
    exercise(module, False, continuous=True)
    exercise(module, True, continuous=True)
    print('[PASS] Disposable observer fixtures; no production changes')


if __name__ == '__main__':
    main()

# end of file
