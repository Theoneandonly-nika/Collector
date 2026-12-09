# Architecture and responsibilities

The project has two separately supervised observers and two retention areas.

## Conntrack component

`conntrack/isip-network-monitor-collector.py` runs one mixed-family conntrack
TCP event stream. Conntrack 1.4.4 does not accept a family filter with the chosen
event mode; the observer deliberately does not launch separate duplicate streams.

The collector validates original/reply tuple structure, family, ports, state and
local endpoint scope before retaining selected fields. It inventories local
addresses at startup; newly assigned addresses require operator consideration.
Health snapshots expose rejected lines, netlink loss notifications, child failures
and storage guards. It does not initially inventory all already-established flows.

Status and historical-incident tools are separate. Current counters reset with a
run, and old health records are analyzed without double-counting cumulative
snapshots. Older conntrack runs are inferred from markers/counter resets rather
than a stable invocation ID.

## Packet and SSH component

`evidence/evidence.py` supervises fixed tcpdump and journalctl subprocesses.
The packet filter selects IPv4 and direct IPv6 TCP control flags. Other IPv6
next headers are passed for decoding; unsupported/truncated extension formats
remain a coverage limitation. Capture uses a bounded snapshot, an 8 MiB buffer
request and text pipes, without a raw packet file or payload dump option.

Only endpoint/time/control-flag fields involving known local addresses are saved.
The local address inventory refreshes once per minute. Kernel capture drops are
observations of missed capture packets, not firewall rejection counters.

The journal observer checks trusted unit/process metadata and allowlists message
patterns. It stores outcome, method, peer endpoint, time and hashed cursor event
ID, excluding account names/fingerprints/raw messages. A private cursor enables
resume. A crash can replay records; the peer query deduplicates SSH event IDs.
An invalid/expired cursor is an operator-visible failure, not silent clearance.

Each evidence run has a random run ID. The service supervises child startup,
periodic statistics, failure and bounded shutdown. Records in unread pipes at
shutdown and crashes/restarts can leave gaps.

## Private writer and retention

The collector and maintenance coordinate through a writer lock. Writers reopen
active paths, so rotation does not require restarting capture. Unsafe objects
and over-budget writes are refused. Compression, archive expiry, count limits
and storage pruning are handled by dedicated maintenance timers.

These are application write guards, not filesystem quotas. A process can fail
or the timer can be delayed. Health counters and historical records make those
limitations visible; they do not guarantee every loss will be reported.

## Query and archive index

`evidence/control.py` provides fixed operations and private peer input.
`evidence/search.py` snapshots file identities under the writer lock, releases the
lock, then scans bounded data. An archive gets cached time bounds only after a
complete valid read. Minimum/maximum timestamps handle out-of-order records.

The cache contains no peer identifiers. File identity uses source, device, inode,
size and mtime. Active files are not skipped. Cache misses are read or reported
as incomplete if the budget is reached. A complete candidate-file inspection is
not a claim of complete event history. Manual privileged edits preserving all
identity metadata require explicit cache invalidation.

The WAF adapter dispatches administration commands. It does not proxy SSH,
modify a web challenge policy, or automatically enforce security decisions.
