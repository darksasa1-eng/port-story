# Visibility and parser behavior

The implementation reads proc net socket tables, process stat files, fd symlink targets, and executable symlink targets. It never reads process environ or cmdline and never changes a process or system setting. Default live operation is Linux-only and scoped to the namespaces visible to the CLI itself.

TCP sockets must have state 0A. UDP entries with the requested nonzero local port are described as bound, including connected UDP sockets; the tool does not promise an application is receiving datagrams. IPv4 and IPv6 proc address words are decoded using the host's native byte order. A fixture from a differently endian host needs appropriate conversion before being inspected locally.

Ownership joins use the socket inode found in fd symlink targets. Inode zero is not attributed. Shared/inherited sockets can have multiple owners. Matching more than one fd from the same process does not duplicate that owner. Kernel visibility and process permissions determine what can be discovered. A process can exit or reuse a PID between reads; this is a diagnostic snapshot, not a transactional kernel audit.

Parent records are parsed using the first opening and final closing parenthesis so a process name containing parentheses does not shift the parent field. Parent chains stop at zero, missing records, cycles, or the configured depth. An incomplete chain is marked in JSON and terminal output. An unreadable executable is omitted; its absence is not proof that the process has no executable.

The default maximum is 100000 process directories, adjustable through the library to 1–1000000. Parent depth is 1–32 with a default of eight. At most 65536 fd entries per process are considered; truncated descriptor scans produce warnings. Socket-table reads are limited to 32 MiB and process stat to 1 MiB. Some directories can change while enumerated. Warnings are conservative and do not establish exactly which ownership information was hidden.

Text output quotes process names and paths. JSON reports may contain local executable paths, PIDs, and UIDs. Neither output is anonymized. No network requests, hostname lookups, automatic privilege escalation, telemetry, persistence, or remediation actions are included.

In watch mode the interval is a sampling cadence, not a guaranteed exact timestamp. A slow scan or callback can delay subsequent snapshots. Errors from inspection or the callback stop the watch. No history file is created automatically.
