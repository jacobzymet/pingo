# Desktop guide

Pingo runs its local interface in a native desktop window.
The existing CLI and full packet hex dumps remain available. The desktop includes
saved connections, native file pickers, shared-key generation, matching peer setup
export, messages, resumable file progress, VPN controls, setup checks, and recovery.

The interface follows your system's light/dark preference. Send, File and Receive
share one focused workspace; activity appears below it, with packet details and
setup diagnostics collapsed until needed.

**App logs** in Activity or Settings shows persistent diagnostic history, with error
and warning filters and an export button. The view refreshes while open and shows the
latest 300 entries across restarts. Logs live in the app's private `logs` directory:
one 1 MiB JSON-lines file plus three rotated backups. Exports include up to 10,000
retained entries. Messages, file names, keys, progress events and packet payloads are
excluded; diagnostic text can still contain local paths and network addresses.
Review exports before sharing. Packet hex remains in the separate in-memory trace.

**This computer** shows a local IPv4 and the total address count. Expand it to see
every assigned IPv4 on Ethernet, Wi-Fi, VPN, virtual, and loopback adapters, including
multiple addresses per adapter. Adapter names and status come from the OS. Down and
link-local addresses remain visible with labels; they are not reachability guarantees.
Addresses refresh every ten seconds, or with **Refresh**. **Use** fills the connection
form's local address without saving it. Adapters without an assigned IPv4 have no
IPv4 to display. This list does not discover your router's public/NAT address.

## Open the app

On Windows, open **`Start Pingo.cmd`** from this checkout. It uses the portable
build if present; otherwise it sets up the Python environment and desktop dependencies.
The first source launch needs Python 3.11+ and Internet access for installation.
For an existing environment:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[gui]"
.\.venv\Scripts\python.exe -m pingo gui
```

When changing Python versions, create a fresh virtual environment instead of
reusing `.venv`. If native dependencies fail to import after recreating it, repair
them with `.\.venv\Scripts\python.exe -m pip install --force-reinstall -e ".[gui]"`.

The Windows desktop uses Microsoft Edge WebView2 Runtime; install the official
[WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/)
if it is missing. The interface and fonts are local; no website, CDN, or browser
tab is needed. The native bridge exposes fixed actions, not arbitrary commands.

## Pair two computers

1. Choose **Add a connection**. Enter the other computer's reachable IPv4 address.
   Enter this computer's IPv4 too if you want to export matching peer setup;
   detected addresses are suggestions, not reachability guarantees.
2. Generate a key on **one computer only**, or select your existing shared key.
   **Set up other computer** writes a new folder containing `peer.toml`, `peer.key`,
   and instructions. Transfer that folder privately through a separate trusted
   channel, then choose **Import** on the other computer.
3. Review the automatic local setup checks, or rerun **Settings → Run setup check**
   after changing networks. Allow inbound IPv4 ICMP echo requests (type 8) from each
   peer on both computers, scoped to the peer address and active firewall profile.
   Keep the firewall enabled. Start **Receive** on the other computer, then use
   **Settings → Test peer connection** to verify an authenticated direct-mode
   handshake. Local checks alone do not prove the peer is reachable.
4. Use **Reopen as Administrator** for network actions on Windows. Open the **Receive**
   tab and start receiving on one computer, then use **Message** or **File** on the other. Stop before switching
   tasks. The desktop enforces one activity per window; run only one Pingo instance
   per endpoint/key, including CLI processes.

VPN has its own screen with client/responder roles, tunnel addresses, a Wintun
file picker on Windows, and expandable route, DNS, source-allowlist, and kill-switch
settings. Default IPv4 routing still requires an explicitly configured exit peer;
see the [IPv4 VPN guide](vpn.md). Ordinary stop/window close waits for cleanup.
Failures may retain protection; **Settings → Restore connectivity after a VPN failure → Remove retained protection**
restores ordinary traffic. Hard termination has the same limitations as the CLI.

Use **Ctrl+1/2/3** to switch workspaces, **Ctrl+N** to add a connection, and
**Ctrl+O** to import one (use **Command** on macOS). Use **Ctrl+Enter** to send a message.
Drafts and selected files remain when switching action tabs. The message composer
shows its UTF-8 byte count and prevents oversized sends.

Setup checks run automatically when selecting/saving a connection and before a
network action. They check the configured addresses, local route/source selection,
actual ICMP socket/capture access, receive-folder writability and free disk space,
plus common VPN configuration conflicts. They do not send packets, change routes,
or modify firewalls. VPN-only failures do not block messages/files. Example IPv4s,
private networks, carrier NAT and link-local addresses have specific guidance;
private addresses are not rejected because they can work on a shared LAN.

**Test peer connection** sends only Pingo's authenticated handshake; it does not
deliver a message/file, create a tunnel or change routes. It tests direct mode:
the other computer must be Receiving, not running a VPN responder. It is bounded
to three attempts per handshake stage, up to one second each, without automatic
reconnection. Like any new confirmed session, it replaces the peer's current
session: stop other sends first and run one instance per endpoint/key. Success
verifies the key/protocol and small ICMP packets in both directions at that time;
it does not verify larger transfers, VPN routing or an Internet exit.

Settings' **What can stop a real connection?** explains NAT, guest Wi-Fi isolation,
DHCP address changes, other VPNs, ICMP inspection/rate limits, MTU, sleep, quotas,
and recovery. Pingo does not infer remote firewall rules or NAT reachability from
a successful local check or ordinary ping.

## Packet trace and private storage

Packet trace starts collapsed; expand it to inspect packets with hex enabled by default.
Pausing freezes the displayed
packets for filtering and hex inspection; it does not pause networking or packet
collection. The interface displays the latest 120 packets; trace exports include
up to 2,000 recent packet/activity records. Export is a bounded snapshot, not an
unlimited capture. Received messages are rendered as text. Keys never appear in
the trace or JavaScript bridge responses; key **paths** are used for file selection.

Connections and generated keys are stored in `%LOCALAPPDATA%\Pingo` on Windows,
or `$XDG_DATA_HOME/pingo` (default `~/.local/share/pingo`) on Linux. Pingo restricts
its storage directory to the current user, SYSTEM and Administrators on Windows,
and mode 0700 on Linux. Protect imported/external keys and custom receive folders
yourself. `pingo gui --data-dir PATH` can select a different storage directory.
If a saved connection is damaged, Pingo keeps the other valid profiles
available. Before you next save or select a connection, it preserves a private
`connections-recovery-*.json` copy of the original. A settings file Pingo cannot
read, including one over 4 MiB, is not overwritten.

## Linux desktop

From the checkout in a graphical session, use a Python virtual environment and a
supported GTK or Qt backend for pywebview. For example, with Qt and its system
libraries available:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[gui]' 'pywebview[qt]'
.venv/bin/python -m pingo gui
```

That opens the interface for configuration. Networking from the desktop requires
root; use the same Python environment and the same private data directory when
launching with the required privileges. Do not grant capabilities to a general
Python interpreter. GUI access for elevated apps depends on your display setup;
the [CLI](cli.md) does not need a graphical session.

## macOS

Install a current Python 3.11+ and run `sh 'Start Pingo.command'` from this checkout.
The launcher installs desktop dependencies if necessary, then asks for your macOS
administrator password through `sudo`. Networking requires root access to raw
ICMP, BPF capture and utun; configuration can also be opened without root.
Settings and generated keys live in `~/Library/Application Support/Pingo`.
When launched with sudo, app-owned files retain the original user's ownership.

For manual source startup:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[gui]'
sudo .venv/bin/python -m pingo gui
```

On Intel Macs, current cryptography releases build from source. Install Xcode
Command Line Tools, Rust, pkg-config and OpenSSL first, and set `OPENSSL_DIR` to
your OpenSSL prefix when installing dependencies. Apple Silicon uses native wheels.
See the [macOS guide](macos.md) for VPN setup, recovery and native builds.

## Portable Windows build

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-desktop.ps1
```

Distribute **`dist/Pingo-Windows.zip`**, or the whole `dist/Pingo` folder. Unzip it
and open `Pingo.exe`; recipients do not
need Python. `Pingo-worker.exe` is a companion process and should remain beside
the app. WebView2 Runtime and, for Windows VPN, the signed official Wintun DLL
are separate prerequisites. The build is unsigned. The script bundles the app,
HTML assets, Python runtime and dependencies using PyInstaller.
Use a maintained 64-bit Python environment for release builds, such as Python
3.13.16 or 3.14.8. Pass `-Python PATH` to the build script to select its interpreter.
