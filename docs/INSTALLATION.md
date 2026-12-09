# Installation and validation

This repository is reviewed source, tests and service templates. It does not
include the original site's full WAF entry point or its guarded deployment
installer. Existing deployments should use their reviewed update/rollback process,
not overwrite their files by copying an unrelated public snapshot.

## Requirements

- Linux with conntrack event support and local address inventory via `ip`.
- Python 3.6+ standard library, conntrack-tools, tcpdump, journalctl/systemd,
  logrotate and permissions to read the journal and open capture sockets.
- Initial target versions: Rocky Linux 8.10, systemd 239, conntrack 1.4.4,
  tcpdump 4.9.3 and logrotate 3.14. Validate other versions independently.

Do not install or enable conntrackd merely to use this observer. The CLI reads
kernel conntrack events; conntrackd's replication/HA daemon is separate.

Run offline tests first:

```sh
python3 -I tests/run_tests.py
```

## Reviewed target layout

| Repository source | Intended installed location |
| --- | --- |
| `conntrack/isip-network-monitor-collector.py` | `/usr/local/libexec/isip-network-monitor-collector.py` |
| `conntrack/isip-network-monitor-maintenance.py` | `/usr/local/libexec/isip-network-monitor-maintenance.py` |
| `conntrack/isip-network-monitor-status` | `/usr/local/sbin/isip-network-monitor-status` |
| `conntrack/isip-network-monitor-incidents` | `/usr/local/sbin/isip-network-monitor-incidents` |
| `evidence/*.py` | `/usr/local/libexec/isip-network-evidence/` |
| Component `.service`/`.timer` files | `/etc/systemd/system/` |
| `conntrack/logrotate.conf` | `/etc/isip-network-monitor/logrotate.conf` |
| `evidence/logrotate.conf` | `/etc/isip-network-evidence/logrotate.conf` |

Programs are root:root 0700, units 0644 and configs 0600. The evidence program
directory is 0700. Both log roots and state roots must be root:root 0700:

```text
/var/log/isip-network-monitor
/var/lib/isip-network-monitor
/var/log/isip-network-evidence
/var/lib/isip-network-evidence
/etc/isip-network-monitor
/etc/isip-network-evidence
```

Create private regular active files without truncating existing files:
`connection-events.log` and `collector-health.log` in the conntrack log root;
`packet-events.jsonl`, `ssh-events.jsonl` and `health.jsonl` in the evidence root.
All must be root:root 0600. Collectors manage private locks and the SSH cursor.
Do not substitute symlinks or use group/world write permissions.

Install rotation configs only in their dedicated component locations. Their
maintenance timers coordinate rotation with writers; do not configure a second
independent rotation job for the same logs.

The original conntrack status tool checks known hashes for its maintained
collector/config/unit snapshot. If deliberately customizing those files, revise
and test the integrity inventory rather than suppressing a mismatch.

## Target-host validation

Review privilege capabilities and service paths, then validate units with
`systemd-analyze verify` before `systemctl daemon-reload`. Test logrotate config
validation in debug mode before real maintenance. Do not enable boot collection
before runtime tests.

Start the conntrack maintenance timer and collector, then the evidence collector
and its maintenance timer. The evidence unit requests the existing collector and
its own timer. The two layers remain independently stoppable with systemctl.
Use a short observation period and preserve a known-working SSH administration
session. This is a privileged monitoring change, not an access-policy change.

After at least 40 seconds, inspect evidence status. Confirm a fresh heartbeat,
packet readiness, actual statistics reports, SSH journal activity when traffic
exists, child liveness, storage and capture loss counters.

Test a fresh SSH login from a second terminal/client and query the actual client
address. Check packet evidence, connection states and accepted authentication.
Validate IPv4/IPv6 as required, natural rotation, record expiry, shutdown and
service recovery in an appropriate isolated rehearsal. Do not intentionally
trigger authentication protections on a production account.

Measure CPU, memory, disk growth and capture loss under normal traffic. Enable
boot startup only after reviewing runtime results and accepting explicit gaps.
Do not restart the collector simply to clear cumulative loss counters.

## Optional WAF command integration

Review `integration/network-dispatch.sh.example` and adapt only the dispatch to
your trusted administration script. Preserve existing commands and argument
handling. This repository does not provide a drop-in replacement for a live WAF.
The same controller can be invoked directly without WAF integration.

## Rollback planning

Record prior files, ownership, modes and service activity before installation.
To remove packet/SSH capture, stop and disable `isip-network-evidence.service`,
remove the optional CLI dispatch through your reviewed rollback process, and
preserve maintenance for records awaiting expiry. Keep conntrack running if it
is still required. No SSH/web/firewall service restart is needed solely to stop
this observer. Do not delete active logs to hide a collection incident.
