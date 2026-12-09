#!/usr/bin/env python3
#
# file: rotation-regression-test.py
# revision history:
# 20261204 (NE): reproduce guard/rotation timing with scaled disposable logs.
# purpose: Compare the prior and revised timer/headroom policy with the real
# collector writer. Simulated clock ticks replace waiting; no traffic is observed.
#
# Import only standard libraries.
import importlib.util
import json
import os
from pathlib import Path
import tempfile


def scenario(module, guard_kib, interval):
    uid, gid = os.geteuid(), os.getegid()
    with tempfile.TemporaryDirectory(prefix='isip-rotation-regression.') as temporary:
        root = Path(temporary)
        active = root / 'connection-events.log'
        active.touch(mode=0o600)
        (root / 'collector-health.log').touch(mode=0o600)
        sink = module.Sink(root, uid, gid, limit=guard_kib * 1024,
                           budget=512 * 1024)
        dropped, rotations = 0, 0
        try:
            for tick in range(1, 601):
                # Scaled records preserve the ratio between growth and checks.
                if not sink.append('connection-events.log', {'fixture': 'x' * 60}):
                    dropped += 1
                if tick % interval == 0 and active.stat().st_size > 10 * 1024:
                    rotations += 1
                    active.rename(root / ('connection-events.log.' + str(rotations)))
                    active.touch(mode=0o600)
            # The hard guard still refuses oversized active logs after the repair.
            with active.open('r+b') as stream:
                stream.truncate(guard_kib * 1024)
            assert not sink.append('connection-events.log', {'fixture': True})
        finally:
            sink.close()
        return dropped, rotations


def main():
    os.umask(0o077)
    path = Path(__file__).with_name('isip-network-monitor-collector.py')
    spec = importlib.util.spec_from_file_location('collector', str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    old_drops, old_rotations = scenario(module, 12, 300)
    new_drops, new_rotations = scenario(module, 32, 60)
    assert old_drops > 0 and new_drops == 0 and new_rotations > 0
    assert module.LIMIT == 32 * 1024 * 1024
    assert module.BUDGET == 512 * 1024 * 1024
    print('[PASS] Prior schedule reproduces active-guard drops in the fixture')
    print('[PASS] Revised schedule rotates before guard, with zero fixture drops')
    print('[PASS] Revised active-file and total-storage guards remain enforced')
    print('Disposable simulation only; not proof against arbitrary traffic bursts.')


if __name__ == '__main__':
    main()

# end of file
