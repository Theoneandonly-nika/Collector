# Operator handover: ISIP network evidence

Maintained evidence source: 0.2.0. Initial deployment target: Rocky Linux 8.10, systemd 239,
Python 3.6+, tcpdump 4.9.3, conntrack-tools 1.4.4. Root administration required.
This guide describes monitoring, not authority to change security policies.

## Start here

```sh
sudo isip-wafctl network status
sudo isip-wafctl network incidents
sudo /usr/local/sbin/isip-network-monitor-incidents --hours 24
```

1. Check service activity and heartbeat age. MainPID and run ID identify a run.
2. Confirm packet readiness and actual statistics reports. A zero drop counter
   before any report is unverified, not measured zero loss.
3. Check kernel drops, diagnostics, rejected records, storage failures and restarts.
4. Review historical incidents separately. Current health does not erase losses.
5. Check maintenance Result and timer activity. An inactive/dead successful oneshot
   is normal. A timer need not have MainPID or service process properties.

Do not paste raw logs or report private endpoint identifiers unnecessarily.
The operator summary commands omit addresses. Raw metadata logs are private.

## Evidence boundaries

| Layer | Evidence retained | What it cannot establish |
| --- | --- | --- |
| Existing conntrack | TCP state changes involving inventoried local endpoints | Every packet or successful authentication/download |
| Packet observer | Timestamp, IPs, ports, selected SYN/SYN-ACK/RST/FIN flags and direction | Firewall verdict, remote receipt, upstream visibility, every packet |
| SSH journal extractor | Peer address/port, event time, classified authentication/connection outcomes | Every SSH message format, account identity in extracted logs, completed transfer |
| Health | Run ID/PID, heartbeat, counters/readiness | All unreported gaps or historical packet reconstruction |

No new raw PCAP, payload dump, cookie, URL, download filename, username or key
fingerprint is written by the addon. Packet snapshots and original journal text
are processed in memory. Existing web/SSH journal logs are independent and can
still contain fields excluded from the addon. Root-only access is not a legal
privacy determination. A website notice remains a proposal, not a deployed item.

The observer uses a bounded snapshot on `any` interface and requests 8 MiB of
capture buffering. It refreshes local addresses each minute. IPv4/direct IPv6 TCP
control flags are filtered; extension/truncated/unsupported formats can escape
classification. Pure ACK/data packets are not retained. Retransmissions and local
capture can yield multiple observations; counts are not unique people or sessions.

## Investigate a reported peer

Get the current public egress address actually used for SSH. Shared NAT, changing
IPs and jump hosts matter. A remote hostname need not be logged or resolve to
that egress address. Do not accept an SSH private key for network troubleshooting.

For an existing shell, `printf '%s\n' "$SSH_CONNECTION"` prints client-IP,
client-port, server-IP and server-port. The first address is the peer the server
sees. Do not accidentally query the server address. Keep that output private.

```sh
sudo isip-wafctl network peer --minutes 10 --port 22
```

| Observations | Interpretation and next step |
| --- | --- |
| Incoming SYN and outgoing SYN-ACK | Attempt and response observed at capture point; remote receipt still unproven |
| SYN without response | Investigate local handling with targeted diagnostics; do not infer a firewall verdict solely from counts |
| Conntrack established | TCP progressed; inspect SSH events next |
| Accepted SSH event | Authentication succeeded; transfer success is separate |
| Failed SSH event | Authentication problem observed; investigate via existing authorized account procedures |
| No matching evidence | Check peer/time/coverage, capture health and IP changes; consider coordinated retry/upstream records |
| PARTIAL coverage | Counts are incomplete; backfill index or adjust bounded budgets |

The peer command aggregates across a window. It does not join exact tuples across
all sources, assign fault, or declare a network innocent. An outgoing packet can
still be blocked later in the local/upstream path. No visibility into Temple's
upstream firewall or the researcher's network is supplied here.

## Efficient archive search

Use `network index --scan-mib 512 --scan-seconds 45` for bounded conntrack backfill.
Repeat partial passes while progress is being made. Content bounds are cached
only for complete valid archive scans. File replacement invalidates identity.
Changing clocks and out-of-order lines do not permit first-line shortcuts; full
minimum/maximum timestamps are used. Active files always require fresh inspection.

The index is metadata only, private, bounded and protected by its own lock. A
second simultaneous index/query can report UNVERIFIED because the index is busy.
It does not hold the capture writer lock during archive scanning. Rotation during
a snapshot can yield incomplete coverage and should be retried, not hidden.

After manual archive repair that preserves inode/size/mtime, invalidate the index.
First ensure no peer/index command is running, then an administrator can remove
only `/var/lib/isip-network-evidence/peer-index.json` after verifying it is the
expected private regular file. The next query rebuilds metadata as it scans.
Do not delete connection logs to clear a query problem.

## Service controls

| Command | Scope |
| --- | --- |
| `network start` | Start both collectors and the new evidence expiry timer |
| `network stop` | Stop both collectors; expiry timers remain |
| `network enable` | Enable/start both collectors and new evidence timer |
| `network disable` | Disable/stop both collectors; expiry timers remain |
| `network self-test` | Parser/privacy/writer/lifecycle/search fixtures, no production capture |
| `network pilot --seconds 30` | New evidence pilot; refuses a concurrently running instance |

Never stop/restart sshd, Nginx, Anubis or firewalld to repair this observer alone.
If isolating only the evidence service, `systemctl stop isip-network-evidence.service`
leaves existing conntrack collection running. Preserve expiry maintenance.

## Storage and permissions

| Location | Purpose |
| --- | --- |
| `/usr/local/libexec/isip-network-evidence/` | Root-only programs, tests and guide |
| `/etc/isip-network-evidence/logrotate.conf` | Exact new evidence rotation config |
| `/var/log/isip-network-evidence/` | Private packet/SSH/health JSONL, locks and SSH cursor |
| `/var/lib/isip-network-evidence/` | Install/repair receipts, rotation state and peer time index |
| `/var/log/isip-network-monitor/` | Existing conntrack logs and health |
| `/etc/systemd/system/isip-network-evidence*` | New collector and maintenance service/timer |
| `/opt/isip-waf/scripts/isip_wafctl.sh` | Recognized WAF entry point with network dispatch |

New log directory 0700, log/state files 0600, programs 0700, units 0644. Owner
root:root. Symlinks, unexpected owners/modes and unsafe objects are refused.

New evidence rotation threshold 8 MiB; maintenance every minute. Each active file
guard 32 MiB. Combined new log ceiling 256 MiB; archive pruning target 192 MiB.
Up to 300 archives per new log; seven-day archive mtime expiry plus idle active
rotation. Pressure can shorten retention; maintenance delays can extend it.
Existing conntrack has its independent 512 MiB ceiling/prune policy. The combined
write ceilings are 768 MiB, not disk quotas; compression can need temporary space.
Index storage is separately bounded at 512 KiB/2,000 timestamp identities.

Do not chmod everything broadly, truncate logs or disable expiry to hide warnings.
A storage guard can stop/restart collection and create gaps. Look at disk space,
maintenance and retained incidents before changing limits.

## Capture-loss incident workflow

Record run ID, PID, report count, packet-kernel-drop count and time. Compare a
later snapshot from the same run. Cumulative drops cannot be interpreted as a
new failure each time, and changing run ID resets counters.

Capture loss was observed in deployment validation. Increasing buffering did not
eliminate all initial drops. Later stable intervals did not clear the earlier
findings. The root cause of those initial drops remains unresolved.

If drops grow, inspect collector/tcpdump CPU scheduling, pipe backpressure,
filesystem costs, capture-buffer allocation and burst load. Do not repeatedly
increase buffers or reset the service merely to obtain a healthy indicator.
A coordinated retry with targeted capture can still be needed. Preserve honest
coverage limits in communications to researchers and upstream operators.

## Recovery and handover acceptance

The SSH extractor resumes from its private cursor; initial collection overlaps
60 seconds. Replay after a crash is possible and SHA256 cursor event IDs support
query deduplication. Expired/unusable cursor errors need explicit investigation;
do not delete the cursor silently and claim uninterrupted history.

Use your reviewed deployment rollback procedure to remove the optional WAF
dispatch and stop/disable only the evidence service. Keep expiry maintenance
for retained records, and leave conntrack active if it is still required.
The server-specific WAF installer/rollback is not published in this repository.

For a new maintainer, demonstrate status/incident interpretation, a fresh external
SSH login and private query, a partial/full indexed lookup, retention checks and
the removal procedure in an isolated rehearsal. Do not reboot production solely
to prove boot enablement. Verify enabled flags and schedule reboot validation in
normal maintenance. Record actual runtime outcomes separately from offline tests.

Source tests are offline fixtures. Indexing performance, privilege restrictions,
retention under production load and reboot behavior require target-host validation.
This public snapshot is not a remotely deployed configuration or complete site
backup. Record those runtime results in your private operations records.
