# Command-line guide

## Install

Use Python 3.11 or newer. Run these commands from the checkout on each computer.
For Intel Mac prerequisites, see the [macOS guide](macos.md).

```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e "."
.\.venv\Scripts\python.exe -m pingo --help
```

```sh
# Linux or macOS
python3 -m venv .venv
.venv/bin/python -m pip install -e '.'
.venv/bin/python -m pingo --help
```

Installing also supplies the `pingo`
entry point; examples use the explicit interpreter to avoid activation issues.
Keep the checkout/virtual environment private, particularly when running elevated.

## Configure two peers

Copy the [example for A](../examples/peer-a.toml) to A and the [example for B](../examples/peer-b.toml) to B.
Replace both `192.0.2.*` addresses in each copy with your computers’ real addresses. Configuration paths for keys and output
directories are relative to the TOML file, not the current working directory.
Use literal IPv4 addresses, not hostnames. Do not use the tunnel's inner address
as the endpoint address.

```powershell
# Peer A
Copy-Item examples/peer-a.toml local-a.toml
.\.venv\Scripts\python.exe -m pingo keygen keys/peer.key
# Peer B
Copy-Item examples/peer-b.toml local-b.toml
```

Linux/macOS equivalent: `cp examples/peer-a.toml local-a.toml` (A),
`cp examples/peer-b.toml local-b.toml` (B), and
`.venv/bin/python -m pingo keygen keys/peer.key` (A).

Securely copy **the same** `keys/peer.key` from A to B through a separate trusted
channel. Do not independently generate two keys. Keygen refuses to overwrite an
existing key. On Linux and macOS, key files must have no group/other permissions (`chmod 600`).
On Windows, restrict the key file ACL to your account and the administrative
account running Pingo. Pingo applies a private Windows ACL when generating keys;
verify permissions after copying a key to the other computer.
Do not paste keys into shell arguments, source control, or logs. Rotate by
stopping both endpoints and replacing their key files with the same new key.

Raw ICMP requires an elevated Administrator terminal on Windows or root /
`CAP_NET_RAW` on Linux. VPN also needs `CAP_NET_ADMIN`, `/dev/net/tun`, and
`iproute2`. The examples use an elevated terminal or `sudo` rather than granting
capabilities to a general Python interpreter. Linux kill-switch support requires
`nftables`; automatic DNS requires `systemd-resolved` and `resolvectl`. Windows VPN
requires `--wintun-dll` pointing to the signed [official Wintun DLL](https://www.wintun.net/)
matching your Python architecture. Pingo does not download or bundle drivers.

Both firewalls/network paths must permit inbound ICMP **echo requests** (type 8)
from the other configured endpoint. Both peers emit requests independently;
ordinary echo replies (type 0) are ignored. Restrict firewall allowances to the
two endpoint addresses. Router NAT mappings, echo identifiers rewritten by NAT,
ICMP inspection, or rate limits can prevent operation. A successful `ping` alone
does not prove that requests can travel in both directions.

## Messages and files

Start the receiver on B in an elevated PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pingo listen --config local-b.toml
```

Send from A in another elevated terminal:

```powershell
.\.venv\Scripts\python.exe -m pingo probe --config local-a.toml
.\.venv\Scripts\python.exe -m pingo message --config local-a.toml "Hello through ICMP"
.\.venv\Scripts\python.exe -m pingo file --config local-a.toml .\example.zip
```

On Linux or macOS, substitute `sudo .venv/bin/python` for
`.\.venv\Scripts\python.exe`. To reverse direction, stop B's listener, start
`listen --config local-a.toml` on A, then send using `local-b.toml` on B. Run only
one Pingo process per endpoint/key at a time. Concurrent sender processes are
unsupported; a new confirmed session replaces the receiver's previous session.

The listener prints JSON-escaped message events. Message success means its
receiver callback ran. File success means all bytes matched the declared size
and SHA-256, the receiver flushed/fsynced the temporary file, and created the
final file atomically without overwriting anything. A received filename is
`TRANSFER_ID-sanitized-name`, and the sender prints that filename only after
receiving the completion acknowledgment. Transfers use bounded 32 KiB chunks;
each chunk is fsynced and checkpointed atomically before acknowledgment. Partial
files and completion records survive session changes and process restarts.
Rerun the same file command to resume; the sender verifies the receiver's prefix
hash before continuing. Identical contents with the same filename return the
existing verified file instead of duplicating it.

The listener retains up to 128 resume records for 24 hours (`--resume-retention`
accepts 60–604800 seconds). Expired partials are removed while the listener runs;
completed files remain. Pending files reserve directory quota. Keep the directory
private: checkpoints and partials contain plaintext. `file --no-resume` uses the
legacy format and cleans partials on session change or exit. Upgrade both peers
to version 0.3 or later for the forward-secret handshake, resumable transfers,
and congestion-aware VPNs. Version 0.3 uses wire protocol v2 and does not connect
to older peers. Existing random shared keys and configurations can be reused.

Defaults: messages up to 60,000 UTF-8 bytes, files up to 64 MiB, receive directory
up to 256 MiB and 1,023 entries. `max_file_bytes` and `max_receive_bytes` adjust
the byte limits (maximum 1 GiB/file and 4 GiB/directory). Stored files must be
cleared manually when the quota is full. The directory should be private and not
modified concurrently; it is not a multi-process quota service.

Each reliable fragment is acknowledged after acceptance. The final fragment's
acknowledgment contains the application's result. A lost acknowledgment retries
with a fresh encryption counter; the receiver deduplicates without repeating
the operation. Stop-and-wait limits throughput to roughly one 1,000-byte fragment
per round-trip, before losses. RTT measurements adapt timeouts; losses double
them, bounded to two seconds. `retry_seconds` is the initial/minimum timeout
(0.05–2 seconds); `attempts` accepts 1–20. `--reconnects 0..20` bounds recovery,
default 10, with connection backoff up to ten seconds. Files reconcile persisted
state after reconnecting. Messages are never automatically replayed after an
ambiguous send failure; check the receiver before rerunning a message command.

Monotonic per-session operation IDs prevent delayed requests from executing
again after the 60-second result cache expires. An expired result cannot be
acknowledged again. Message deduplication does not survive a new session;
resumable files also retain their content identity and completion state.

## Live traffic

Network commands queue JSON records for sent/received Pingo wire packets on stderr:
timestamps, direction, byte counts, cumulative totals, throughput, and complete
encrypted payloads as hex. Handshakes, keepalives,
fragments and acknowledgments are included. VPN commands also emit TUN metadata:
addresses, protocol, congestion window and RTT. Keys and decrypted TUN payloads
are not dumped. Counters are per layer/direction and exclude outer headers.

`--traffic hex` is the default. `--traffic summary` omits hex; `--traffic off`
disables packet output. A bounded background writer flushes records without blocking networking.
When output falls behind, records are dropped rather than accumulating unbounded
memory; the next retained record reports `dropped_since_last`. Normal shutdown
allows up to one second to drain the queue. A crash may lose buffered records. Results/messages remain on stdout;
diagnostics share stderr with traffic JSON. Treat captured traces as sensitive.
