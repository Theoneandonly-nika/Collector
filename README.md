![Collector](assets/banner.svg)

![Python: standard library](https://img.shields.io/badge/Python-standard%20library-3776AB?style=flat-square&logo=python&logoColor=white) ![Platform: Linux](https://img.shields.io/badge/Platform-Linux-242938?style=flat-square&logo=linux&logoColor=white) ![Evidence: TCP + SSH](https://img.shields.io/badge/Evidence-TCP%20%2B%20SSH-2a8c71?style=flat-square)

**[Quick start](#quick-start-offline-tests)** · **[Commands](#operator-commands)** · **[Architecture](docs/ARCHITECTURE.md)** · **[Operations](docs/OPERATIONS.md)**

---

Linux TCP connection metadata and SSH outcome monitoring, with private logs,
bounded retention, health reporting and archive-aware peer lookups.

Developed by Nika Erkomaishvili during server administration work. The project
combines Linux connection tracking, selected TCP control-packet observations and
sanitized SSH journal events. It can be administered independently or through a
small integration with an existing WAF administration command.

**This is a monitoring tool, not a firewall or proof that a network is fault-free.**
Packet loss, restart gaps, upstream filtering and expired history limit what can
be concluded. An empty query is never a guarantee that no attempt occurred.

## Evidence sources

| Source | Retained evidence | Important boundary |
| --- | --- | --- |
| Linux conntrack | TCP connection state transitions | Established TCP does not mean successful SSH authentication |
| tcpdump | SYN, SYN-ACK, RST and FIN endpoint metadata | Not every packet, a firewall verdict or proof of remote delivery |
| Existing sshd journal | Classified accepted/failed authentication and supported connection events | No usernames/fingerprints retained by the extractor; not a completed-transfer record |
| Collector health | Heartbeats, readiness, cumulative counters and incidents | Current health does not erase historical loss |

The packet observer covers TCP ports on local addresses, including inbound and
outbound control packets. SSH continues through sshd. Integrating the commands
with a WAF toolkit does not put SSH behind an HTTP reverse proxy.

## Repository map

- `conntrack/`: supervised collector, maintenance, status, historical incidents,
  service definitions and lifecycle/rotation regression tests.
- `evidence/`: packet and SSH observer, query controller, archive time index,
  maintenance, units and disposable tests.
- `integration/`: small WAF CLI dispatch example.
- `docs/`: architecture, operations, installation and privacy/coverage notes.
- `tests/run_tests.py`: offline test runner; no root or live traffic required.

The full private WAF entry point, deployment receipts, server-specific installer,
production logs, SSH keys and raw incident reports are deliberately not included.
The source uses fixed application paths and service names documented below. It
must be reviewed for the target system before deployment.

## Quick start: offline tests

Python standard library only. Run on Linux:

```sh
python3 -I tests/run_tests.py
```

The suite exercises parsing, metadata field selection, IPv4/IPv6 handling,
observer failure and shutdown, rotation-safe writes, storage guards, historical
loss reporting, and content-indexed archive queries using disposable fixtures.
It does not start packet capture, inspect actual journals or modify system units.

The deployment compatibility target is Python 3.6+, systemd 239 and Rocky Linux 8.
CI runs the offline suite on newer supported Python versions and checks Python
3.6 syntax. That syntax check is not a full Python 3.6 runtime test.

Live collection additionally requires root/capabilities, conntrack-tools,
tcpdump, iproute, systemd/journalctl and logrotate. See [installation](docs/INSTALLATION.md)
and [operations](docs/OPERATIONS.md) before starting any privileged observer.

## Operator commands

Once installed at the documented locations:

```sh
sudo python3 -I /usr/local/libexec/isip-network-evidence/control.py status
sudo python3 -I /usr/local/libexec/isip-network-evidence/control.py peer --minutes 10 --port 22
sudo python3 -I /usr/local/libexec/isip-network-evidence/control.py incidents
```

With the optional WAF CLI adapter, the same operations become:

```sh
sudo isip-wafctl network status
sudo isip-wafctl network peer --minutes 10 --port 22
sudo isip-wafctl network incidents
```

The peer IP is entered at a hidden prompt, not as a command-line argument. Reports
omit it. Packet/conntrack port filters match either endpoint. SSH journal records
do not retain the local listening port; SSH outcomes remain scoped to the service,
peer and time window and explicitly report that limitation.

## Archive index

An initial query can hit its bounded scan budget. Backfill conntrack archive time
ranges with:

```sh
sudo python3 -I /usr/local/libexec/isip-network-evidence/control.py index --scan-mib 512 --scan-seconds 45
```

Repeat bounded passes while they make progress. The index caches only timestamp
bounds from fully inspected valid archives. It contains hashed file identities
and numeric times, not client addresses or event records. Future queries skip
unchanged archives known to be outside the requested window. Active logs always
require inspection. Rotation/replacement can invalidate candidates.

PARTIAL output remains partial. Complete candidate inspection means the selected
retained files were accounted for, not that every historical connection was logged.

## Privacy and limits

Root-only permissions, rotation, expiry, compression and application storage
guards are part of the design. The addon does not save raw PCAPs, session contents,
cookies, URLs, usernames, key fingerprints or download filenames. It processes
bounded packet snapshots and original journal messages in memory. Original web
and SSH logs are separate and may contain fields excluded from this addon.

IP addresses, ports, timestamps and outcomes are still sensitive operational
metadata. Restricted access and documentation do not by themselves establish
privacy/legal compliance. Deployment operators should review local requirements
and any appropriate privacy notice. No browser popup or consent mechanism is
implemented by this repository.

See [privacy and coverage](docs/PRIVACY_AND_LIMITS.md), [operations](docs/OPERATIONS.md)
and [architecture](docs/ARCHITECTURE.md). Known capture losses are kept as findings.
This repository does not claim lossless collection or automated fault attribution.
