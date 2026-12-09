# Privacy and evidence limits

## Retained data

The collectors save operational metadata: IP addresses, ports, observation/event
times, TCP states/control flags and classified authentication outcomes. IP
addresses and access timing remain potentially identifying even without names.
A NAT/shared address must not be treated as a unique person.

New metadata extraction excludes cookies, URLs, filenames, application/session
contents, raw PCAPs, usernames and key fingerprints. Limited packet snapshots and
original SSH messages enter process memory before selected fields are retained.
Existing web and SSH logs are not changed and may contain other information.

Root-only files, limited retention and identifier-free summaries reduce exposure.
They do not anonymize raw stored addresses or establish legal compliance. No
website privacy notice, cookie consent mechanism or SSH login banner is added.
Operators should accurately describe practices and review applicable institutional
requirements before publishing any notice.

Do not upload live logs, SSH keys, raw diagnostic outputs, receipts, cursors or
private reports to this repository. Use documentation addresses and synthetic
fixtures when reporting a parser issue. Automated ignore patterns are only one
safeguard; review each proposed commit.

## Retention and capacity

| Component | Rotation threshold | Active-file guard | Known-log ceiling | Archive pruning target |
| --- | --- | --- | --- | --- |
| Conntrack | 10 MiB | 32 MiB | 512 MiB | 384 MiB |
| Packet/SSH evidence | 8 MiB | 32 MiB | 256 MiB | 192 MiB |

Maintenance checks each minute, expires archives by seven-day filesystem mtime,
limits archive counts and rotates idle active logs for expiry. The system does
not promise seven complete days: pressure/count limits may remove records sooner,
and maintenance delays may retain them longer. Combined log ceilings are 768 MiB,
not disk quotas, with additional transient compression/state storage possible.
The peer time index has its own 512 KiB/2,000-entry cap and no client addresses.

## Interpreting evidence

- No record is not proof that no attempt occurred.
- Capture does not observe upstream or remote firewall decisions.
- A packet observed on the server may still fail later in the delivery path.
- Established TCP is not accepted authentication or completed download.
- Authentication acceptance is not proof of successful corpus transfer.
- Aggregate counts are not exact cross-source connection joins.
- Budget-limited/changed/corrupt sources must retain incomplete coverage flags.
- A current healthy snapshot does not erase prior loss or missing history.
- Zero reported capture/netlink loss is not proof of perfect observation.

Packet capture drops occurred during development validation. The code retains
cumulative findings, recognizes actual tcpdump periodic/shutdown statistics, and
requests larger capture buffering. It does not claim the initial loss cause is
resolved or that arbitrary bursts can be captured without loss.
