<div align="center">

<img src="docs/assets/intro.gif" alt="Port Story: read-only Linux port inspection" width="100%" />

# Port Story

### A port number is only the beginning.

Find a TCP listener or bound UDP socket, its visible processes, executables, and parent chain.

**Go · Linux-first · Read-only · JSON/JSONL · Zero dependencies · MIT**

[Usage](#usage) / [Visibility and limits](docs/behavior.md) / [Releases](https://github.com/darksasa1-eng/port-story/releases)

</div>

“Address already in use” tells you what failed. Port Story helps explain what is already there without killing it, opening a remote shell, resolving DNS, or installing a background agent.

## Usage

Go 1.23 or newer on Linux:

```sh
go install github.com/darksasa1-eng/port-story/cmd/port-story@v0.1.0
port-story 8080
port-story -json 8080
port-story -watch 1s 8080
port-story -json -watch 1s 8080
```

Flags precede the port. A successful inspection exits 0 even when no matching socket is visible. Invalid input or an inspection failure exits 1. `-version` and `-h` need no port.

<img src="docs/assets/walkthrough.gif" alt="Actual CLI output from a controlled loopback listener and JSON inspection" width="100%" />

## What it explains

| Detail | Source and meaning |
| --- | --- |
| Address and protocol | Current network namespace's tcp/tcp6/udp/udp6 tables |
| TCP state | Only LISTEN sockets; established connections are excluded |
| UDP state | Bound sockets, not a TCP-style listening guarantee |
| UID and socket inode | Kernel socket-table fields |
| Visible owners | Socket inode links under readable process fd directories |
| Executable | Process exe symlink, when readable |
| Parent chain | Bounded parent traversal from process stat records |

One socket can have several visible owners, such as after descriptor inheritance. Duplicate descriptors in one process are deduplicated. Numeric PID sorting stabilizes owner lists; process/socket snapshots themselves are not atomic.

No process command-line arguments or environment values are collected. Names and executable paths are quoted in terminal output to prevent control-character formatting. Those paths can still reveal local information; review reports before sharing.

## Read-only by design

<img src="docs/assets/boundaries.gif" alt="Actual CLI validation failures for invalid ports and watch intervals" width="100%" />

There is no kill, restart, sudo, firewall, or configuration-writing command. The tool does not invoke lsof, ss, netstat, or a shell to perform inspection.

Watch produces successive snapshots rather than a terminal-control interface. JSON watch output is one complete report per line, suitable for jq or another consumer. Ctrl+C stops the watcher. Intervals must be 100ms through one hour.

## Visibility is not certainty

- Live inspection currently supports Linux only. It does not claim Windows/macOS support.
- Only the current process/network namespaces are visible; container or host sockets outside them may be absent.
- Permissions, hidepid, exiting processes, descriptor churn, and PID reuse can make ownership incomplete or stale.
- An empty result means no matching supported socket was visible at that instant, not that binding will succeed.
- Parent traversal is limited to eight ancestors by default, detects cycles, and marks truncation.
- The default process budget is 100,000, and each fd scan is capped at 65,536 entries. Hitting a limit produces an incomplete-visibility warning.
- Socket tables are bounded to 32 MiB each; stat inputs to 1 MiB. Unsupported/malformed input is not silently treated as trustworthy data.

## Library use

```go
report, err := portstory.Inspect(8080, portstory.Options{})
if err != nil {
    return err
}
```

Import `github.com/darksasa1-eng/port-story`; the package name is `portstory`. Options allow parent-depth/process limits and an explicit ProcRoot for controlled fixtures. A custom proc root must be trusted local input. `Watch` accepts a done channel and report callback.

## Verify

```sh
go test -race -count=10 ./...
go vet ./...
go test -fuzz=FuzzAddressDecoder -fuzztime=5s -parallel=2 .
```

Tests include a real local TCP listener, synthetic proc fixtures, IPv4/IPv6 decoding, parent names containing parentheses, duplicate descriptors, missing owners, scan limits, cycles, watch cancellation, bounded reads, and invalid CLI input. No tests require elevated permissions or external services.

[Contributing](CONTRIBUTING.md) / [Security](SECURITY.md) / [MIT](LICENSE)
