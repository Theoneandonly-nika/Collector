#!/usr/bin/env python3
#
# file: tests.py
# revision history:
# 20261206 (NE): offline evidence, privacy, writer and lifecycle regression tests.
# purpose: All observer traffic is synthetic; no real packet socket, journal,
# SSH server, production log or service is used by these tests.
#
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types

HERE = Path(__file__).resolve().parent


def load():
    spec = importlib.util.spec_from_file_location('evidence_test', str(HERE / 'evidence.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parser_tests(module):
    expected = {'packet_capture_count': 4421, 'packet_filter_counter': 4701,
                'packet_kernel_drops': 204}
    assert module.packet_statistics('tcpdump: 4421 packets captured, 4701 packets received by filter, 204 packets dropped by kernel') == expected
    assert module.packet_statistics('1 packet captured') == {'packet_capture_count': 1}
    assert module.packet_statistics('204 packets dropped by kernel') == {'packet_kernel_drops': 204}
    assert module.packet_statistics('0 packets dropped by kernel') == {'packet_kernel_drops': 0}
    for invalid in ('warning: 10 packets captured', '1 packets captured, junk',
                    '1 packets captured, 1 packets captured', '1 packets captured trailing'):
        assert module.packet_statistics(invalid) is None
    print('[PASS] Periodic/shutdown capture statistics, singular/plural and nonzero drops')
    local = {'192.0.2.2', '2001:db8::2'}
    syn = '1800000000.123456 IP 192.0.2.1.45000 > 192.0.2.2.22: Flags [S], seq 1, win 123, length 0'
    answer = '1800000000.123457 IP 192.0.2.2.22 > 192.0.2.1.45000: Flags [S.], seq 2, ack 2, length 0 PAYLOAD_SECRET'
    a = module.packet_record(syn, local, 'a' * 32)
    b = module.packet_record(answer, local, 'a' * 32)
    assert a['direction'] == 'inbound' and a['kind'] == 'SYN'
    assert b['direction'] == 'outbound' and b['kind'] == 'SYN_ACK'
    assert 'PAYLOAD_SECRET' not in json.dumps(b)
    ipv6 = syn.replace('IP ', 'IP6 ').replace('192.0.2.1', '2001:db8::1').replace('192.0.2.2', '2001:db8::2')
    assert module.packet_record(ipv6, local, 'a' * 32)['kind'] == 'SYN'
    assert module.packet_record(syn.replace('Flags [S]', 'Flags [.]'), local, 'a' * 32) is None
    assert module.packet_record(syn, {'198.51.100.1'}, 'a' * 32) is None
    assert module.packet_record(syn.replace('[S]', '[R.]'), local, 'a' * 32)['kind'] == 'RST'
    assert module.packet_record(syn.replace('[S]', '[F.]'), local, 'a' * 32)['kind'] == 'FIN'
    entry = {'_SYSTEMD_UNIT': 'sshd.service', '_COMM': 'sshd', '__CURSOR': 's=abc;i=1',
             '__REALTIME_TIMESTAMP': '1800000000123456',
             'MESSAGE': 'Accepted publickey for PRIVATE_USER from 192.0.2.1 port 45000 ssh2: ED25519 SHA256:PRIVATE_KEY'}
    row = module.ssh_record(entry, 'a' * 32)
    assert row['outcome'] == 'accepted' and row['client_ip'] == '192.0.2.1'
    assert 'PRIVATE_' not in json.dumps(row)
    assert row['event_id'] == module.ssh_record(entry, 'b' * 32)['event_id']
    assert module.ssh_record(dict(entry, _COMM='sudo'), 'a' * 32) is None
    for message, outcome in [
        ('Failed password for invalid user SECRET from 192.0.2.1 port 45000 ssh2', 'failed'),
        ('Invalid user SECRET from 2001:db8::1 port 45000', 'invalid_user'),
        ('Connection closed by authenticating user SECRET 192.0.2.1 port 45000 [preauth]', 'closed'),
        ('Disconnected from user SECRET 192.0.2.1 port 45000', 'disconnected'),
    ]:
        result = module.ssh_record(dict(entry, MESSAGE=message), 'a' * 32)
        assert result and result['outcome'] == outcome
        assert 'SECRET' not in json.dumps(result)
    assert module.ssh_record(dict(entry, MESSAGE='sudo command with 192.0.2.1'), 'a' * 32) is None
    print('[PASS] IPv4/IPv6 control flags, reply direction and SSH outcome classification')
    print('[PASS] Payload, usernames, fingerprints and unrelated journal messages excluded')


def writer_tests(module):
    uid, gid = os.geteuid(), os.getegid()
    with tempfile.TemporaryDirectory(prefix='isip-evidence-writer.') as temporary:
        root = Path(temporary)
        for name in module.BASES:
            (root / name).touch(mode=0o600)
        writer = module.Writer(root, uid, gid, limit=256, budget=1024)
        try:
            assert writer.append(module.BASES[0], {'test': 1})
            (root / module.BASES[0]).rename(root / (module.BASES[0] + '.1'))
            assert writer.append(module.BASES[0], {'test': 2})
            assert '2' in (root / module.BASES[0]).read_text()
            assert '1' in (root / (module.BASES[0] + '.1')).read_text()
            for i in range(100):
                if not writer.append(module.BASES[0], {'test': i}):
                    break
            else:
                raise AssertionError('size guard missing')
            assert (root / module.BASES[0]).stat().st_size <= 256
            target = root / 'untouched'
            target.write_bytes(b'unchanged')
            (root / module.BASES[1]).unlink()
            (root / module.BASES[1]).symlink_to(target)
            try:
                writer.append(module.BASES[1], {'test': 3})
            except (ValueError, OSError):
                pass
            else:
                raise AssertionError('symlink accepted')
            assert target.read_bytes() == b'unchanged'
        finally:
            writer.close()
    print('[PASS] Writer reopening after rotation, storage guard and symlink refusal')


def lifecycle_tests(fail=False, continuous=False):
    module = load()
    class OSAdapter:
        def __getattr__(self, name):
            return getattr(os, name)
        def geteuid(self):
            return 0
    class FakePath(type(Path())):
        def is_file(self):
            return True if str(self) == '/usr/sbin/tcpdump' else super().is_file()
    actual_writer = module.Writer
    module.Writer = lambda root: actual_writer(root, os.geteuid(), os.getegid())
    actual_fd, popen = module.private_fd, module.subprocess.Popen
    module.os, module.Path = OSAdapter(), FakePath
    module.private_fd = lambda path, create=False, uid=0, gid=0: actual_fd(path, create, os.geteuid(), os.getegid())
    module.check_dir = lambda path: None
    module.local_addresses = lambda: {'192.0.2.2'}
    children = []
    try:
        with tempfile.TemporaryDirectory(prefix='isip-evidence-observers.') as temporary:
            root = Path(temporary)
            module.ROOT = root
            fake = root / 'observer.py'
            fake.write_text('''import sys,time,json,os,signal
label=sys.argv[1]
if label=='packet':
 if 'fail' in sys.argv:
  print('PRIVATE_DIAGNOSTIC',file=sys.stderr,flush=True);sys.exit(2)
 print('listening on any, link-type LINUX_SLL',file=sys.stderr,flush=True)
 print('tcpdump: 4421 packets captured, 4701 packets received by filter, 204 packets dropped by kernel',file=sys.stderr,flush=True)
 print('1800000000.123456 IP 192.0.2.1.45000 > 192.0.2.2.22: Flags [S], length 0',flush=True)
 print('1800000000.123457 IP 192.0.2.2.22 > 192.0.2.1.45000: Flags [S.], length 0',flush=True)
else:
 print(json.dumps({'_SYSTEMD_UNIT':'sshd.service','_COMM':'sshd','__CURSOR':'s=abc;i=1','__REALTIME_TIMESTAMP':'1800000000123456','MESSAGE':'Accepted publickey for PRIVATE_USER from 192.0.2.1 port 45000 ssh2: ED25519 PRIVATE_KEY'}),flush=True)
 if 'continuous' in sys.argv:
  time.sleep(.2);os.kill(os.getppid(),signal.SIGTERM)
time.sleep(30)
''')
            def launch(command, **kwargs):
                label = 'packet' if 'tcpdump' in command[0] else 'ssh'
                if label == 'packet':
                    assert '-A' not in command and '-X' not in command and '-w' not in command
                    assert module.FILTER == command[-1]
                    assert command[command.index('-B') + 1] == '8192'
                child = popen([sys.executable, str(fake), label] +
                              (['fail'] if fail and label == 'packet' else []) +
                              (['continuous'] if continuous else []), **kwargs)
                children.append(child)
                return child
            module.subprocess.Popen = launch
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = module.collect(None if continuous else 1)
            assert all(child.poll() is not None for child in children)
            assert 'PRIVATE_' not in output.getvalue() and '192.0.2.' not in output.getvalue()
            content = ''.join(p.read_text() for p in root.glob('*.jsonl'))
            assert 'PRIVATE_' not in content
            if fail:
                assert code == 2
                assert 'packet_unexpected_exit' in content
            else:
                assert code == 0
                assert 'SYN_ACK' in content and 'accepted' in content
                assert 'packet_stats_reports' in content
                assert '"packet_kernel_drops": 204' in content or '"packet_kernel_drops":204' in content
                assert 'packet_diagnostic_lines' not in content
                assert (root / 'ssh.cursor').read_text() == 's=abc;i=1'
            print('[PASS] ' + ('Unexpected child failure is recorded and cleanup is bounded' if fail else
                              'Continuous SIGTERM cleanup and cursor checkpoint' if continuous else
                              'Integrated observer pipeline stores sanitized packet/SSH metadata'))
    finally:
        module.subprocess.Popen = popen
        for child in children:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)


def main():
    os.umask(0o077)
    module = load()
    parser_tests(module)
    writer_tests(module)
    lifecycle_tests()
    lifecycle_tests(fail=True)
    lifecycle_tests(continuous=True)
    print('[PASS] All tests used disposable files and fake observer processes only')


if __name__ == '__main__':
    main()

# end of file
