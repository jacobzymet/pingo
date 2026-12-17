# Pingo

Pingo connects two computers over IPv4 ICMP, the protocol used by `ping`. It
sends encrypted messages and files directly between the two peers, without an
account or relay. An optional VPN carries IPv4 packets over the same connection.

Pingo is **experimental**. Use it on a network you administer, with two
directly reachable IPv4 addresses and permission to exchange ICMP echo requests
in **both** directions. A shared LAN is a good place to start. Pingo does not
traverse NAT, support IPv6, or connect more than two peers. Encryption protects
the contents; it doesn't disguise the traffic.

![Pingo’s Send and receive workspace showing two sample peers, a Test peer button, a message composer, and the activity panel](docs/images/pingo-send-receive.png)

## Start here

| To… | Go to |
| --- | --- |
| Send your first message | [Pair two computers](#pair-two-computers) |
| Use Pingo without a desktop | [Command-line setup](docs/cli.md#install) |
| Transfer a file or resume an interrupted send | [Messages and files](docs/cli.md#messages-and-files) |
| Connect an IPv4 tunnel or undo its routing changes | [VPN guide](docs/vpn.md) · [Recovery](docs/vpn.md#stop-and-recover-connectivity) |
| Understand the encryption or report a vulnerability | [Security boundaries and reporting](SECURITY.md) · [Wire protocol](docs/protocol.md) |

## Pair two computers

Use matching Pingo versions on both machines. For a source installation, start
with Python 3.11 or newer and a private checkout on each computer:

```sh
git clone https://github.com/jacobzymet/pingo.git
cd pingo
```

| Platform | Open the desktop app | Networking requirements |
| --- | --- | --- |
| Windows | Open [Start Pingo.cmd](Start%20Pingo.cmd). The desktop uses Edge WebView2. | Choose **Reopen as Administrator** for network actions. Only the VPN needs the signed Wintun driver. |
| macOS 12+ | Run `sh 'Start Pingo.command'`. [Intel Mac prerequisites](docs/desktop.md#macos) | The launcher asks for administrator privileges. The VPN uses the built-in utun interface. |
| Linux | Follow the [Linux desktop setup](docs/desktop.md#linux-desktop), or use the [CLI](docs/cli.md). | The desktop needs a graphical session and root for networking. The VPN also requires TUN and iproute2. |

1. On **computer A**, choose **Add a connection**. Set the peer to B's IPv4
   address and the local address to A's IPv4 address. Generate a shared key and
   choose **Save connection**. Generate the key **only on A**.
2. On A, choose **Set up other computer**. Transfer the resulting folder to B
   using a separate, trusted channel: it contains the secret `peer.key`. On B,
   choose **Import** and open the folder's `peer.toml`.
3. On **B**, open **Receive** and choose **Start receiving**. On **A**, open
   **Settings → Test peer connection**. A successful test verifies that the
   peers completed an authenticated handshake; ordinary `ping` does not.
4. On **A**, open **Message**, enter some text, and choose **Send message**.
   Check that it appears on B. To reverse direction, stop B's listener and
   start **Receive** on A. Run only one Pingo instance per endpoint and key.

No virtual adapter, DNS change, or VPN configuration is needed for a message or file.

![Pingo in dark mode showing a file transfer in progress, with the bytes sent, progress bar, and Stop button](docs/images/pingo-file-transfer-dark.png)

*An in-progress file transfer in dark mode. Both screenshots use sample data.*

## Send from a terminal

After [installing the CLI](docs/cli.md#install) and [configuring both peers](docs/cli.md#configure-two-peers),
start the listener on B. These examples are for Linux or macOS; use an elevated
PowerShell and `.\.venv\Scripts\python.exe` in place of `sudo .venv/bin/python` on Windows.

```sh
# Computer B: leave this running.
sudo .venv/bin/python -m pingo listen --config local-b.toml
```

```sh
# Computer A
sudo .venv/bin/python -m pingo message --config local-a.toml "Hello from A"
```

**For a file**, use **File** in the desktop or replace the message command with
`file --config local-a.toml example.zip` and supply a file that exists. The
receiver checks its size and SHA-256 before publishing it under a new name. If
a transfer stops, run the same command again to resume a matching checkpoint.
Messages aren't automatically resent after an ambiguous failure: check B before
sending again.

## Limits and troubleshooting

| What you see | What to check |
| --- | --- |
| The local setup check passes but the peer test fails | B must be in **Receive**, not VPN mode. Confirm both endpoints use the same key and current addresses. Both hosts must admit inbound IPv4 echo requests from the other peer. Keep the firewall enabled and scope any allowance to that peer. |
| A transfer stops with a quota error | Defaults are 64 MiB per file and 256 MiB for the receive directory. Completed files stay there until you move them. See [limits and retention](docs/cli.md#messages-and-files). |
| Files arrive slowly | Direct transfers wait for acknowledgments, so a high-latency link can be slow even when it has ample bandwidth. Text messages are limited to 60,000 UTF-8 bytes. |
| Connectivity doesn't return after a VPN failure | Stop the VPN first. Follow the [recovery steps](docs/vpn.md#stop-and-recover-connectivity) for your OS; protection can remain active by design. On macOS, see [the platform guide](docs/macos.md). |

## What is protected

A random 32-byte key authenticates the peer. A Noise handshake establishes
fresh session keys; ChaCha20-Poly1305 protects data in transit. Someone who
later learns the shared key alone cannot decrypt previously completed v0.3
sessions, but **can impersonate a peer in future sessions**. Use a different
key for each pair.

Network observers can still see the peers' addresses, packet timing and sizes.
Received files, partial transfers, checkpoints and key files are **not encrypted
at rest**. Keep them private. Diagnostic exports can contain paths and network
addresses; review them before sharing. For the full boundaries and private
reporting guidance, see [Security](SECURITY.md).

## Reference

[Desktop controls, logs and portable builds](docs/desktop.md) ·
[CLI settings and packet traces](docs/cli.md) ·
[macOS setup](docs/macos.md) · [Protocol](docs/protocol.md) ·
[Testing](docs/testing.md) · [Measurement tools](docs/measurement.md)

Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE) for attributions.
