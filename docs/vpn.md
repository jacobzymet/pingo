# IPv4 VPN guide

Start with a [working pair of peers](cli.md#configure-two-peers). The examples
below assume Linux unless noted; see the [macOS guide](macos.md#vpn) for utun.

The VPN carries IP datagrams through the same authenticated transport. It uses
best-effort delivery, leaving reliability to inner TCP or other applications.
MTU is 1,000 bytes. Authenticated feedback grows the congestion window on delivery
and halves it on loss. Pacing is capped at 200 data packets/second and 64 in flight;
VPN datagrams are not retransmitted. IPv6 packets are
rejected. Peer source addresses default to the TUN subnet; add explicit
`--allowed-source CIDR` values for routed source networks (providing any replaces
that default). A peer holding the shared key is trusted within that allowlist.
Upgrade both peers: the congestion-aware VPN uses handshake mode `C` and refuses
legacy mode `V` instead of mixing incompatible implementations.

## Start with the tunnel subnet

Start B as VPN responder (no default route on the exit peer):

```sh
sudo .venv/bin/python -m pingo vpn --config local-b.toml --listen \
  --address 10.77.0.2/30
```

Then A as initiator, initially using just the connected tunnel subnet:

```sh
sudo .venv/bin/python -m pingo vpn --config local-a.toml \
  --address 10.77.0.1/30
# From a separate terminal on A: ping 10.77.0.2
```

## Routes and DNS

For a selected remote network, run A with:

```sh
sudo .venv/bin/python -m pingo vpn --config local-a.toml \
  --address 10.77.0.1/30 --route 192.168.50.0/24 \
  --allowed-source 10.77.0.0/30 --allowed-source 192.168.50.0/24
```

The source allowlist admits replies from that remote network. B must have
forwarding/firewall rules and a return route from that network to `10.77.0.0/30`,
or deliberate NAT. To send default IPv4 traffic from A through B:

```sh
sudo .venv/bin/python -m pingo vpn --config local-a.toml \
  --address 10.77.0.1/30 --default-route --allowed-source 0.0.0.0/0
```

That last command changes A's routing after authentication. It pins B's outer
address to the original gateway/interface before adding `0.0.0.0/1` and
`128.0.0.0/1` through TUN. It refuses existing conflicting routes and custom
policy routing instead of replacing them. Existing more-specific IPv4 routes
(including local LAN routes) still win. Thus it routes **default IPv4 traffic**,
not literally every packet. With `--default-route`, the client kill switch is
enabled automatically and blocks outside traffic, including external IPv6 and
excluded routes. `--kill-switch` also protects selected-route clients;
`--no-kill-switch` opts out. The responder/exit must not enable a client kill switch.

Allowing `0.0.0.0/0` is necessary for Internet replies with arbitrary source
addresses; it trusts B to deliver packets from any IPv4 source. Without expanding
the allowlist, only replies sourced within the TUN subnet are accepted.

**Internet exit setup is explicit and remains the administrator's responsibility.**
Pingo does not change B's forwarding, firewall, NAT, or DNS configuration.
If you operate an exit, configure and document
its forwarding, return routing or NAT separately according to your platform's
policy. Start with the tunnel subnet before changing default routes or DNS.

Default-route clients configure tunnel DNS automatically using `1.1.1.1`, unless
you supply one or more `--dns IPv4` resolvers reachable through B. Resolver /32
routes prevent LAN routes taking precedence. `--no-dns` leaves DNS untouched.
Linux uses `resolvectl` only on the new link; Windows creates an owned catch-all
NRPT rule and refuses existing effective DNS policies. Cleanup reverts/removes
that state. DNS setup errors retain an active kill switch.

## Windows

Windows VPN uses the same flags in an Administrator PowerShell:

```powershell
# B: responder
.\.venv\Scripts\python.exe -m pingo vpn --config local-b.toml --listen `
  --address 10.77.0.2/30 --wintun-dll C:\Tools\Wintun\wintun.dll
# A: client
.\.venv\Scripts\python.exe -m pingo vpn --config local-a.toml `
  --address 10.77.0.1/30 --wintun-dll C:\Tools\Wintun\wintun.dll
```

Pingo verifies the DLL signature, creates its own adapter, and refuses existing
adapters. Routes use ActiveStore and are journaled for reversal. Windows exit
forwarding and NAT must be configured separately if your deployment requires them.

## Stop and recover connectivity

Linux protection uses a dedicated atomic nftables table; Windows uses persistent
WFP block filters installed in a transaction. Loopback, IPv4 tunnel traffic and
outer ICMP to the configured peer are permitted. Protection remains throughout
reconnection. Failures and crashes retain protection; normal Ctrl+C/SIGTERM/exit
removes it after DNS/routes cleanup. Restore connectivity after failure with:

```sh
# Linux: exact table identity printed at startup
sudo .venv/bin/python -m pingo unlock --table pingo_<32_hex_digits>
```

```powershell
# Windows: removes only Pingo filters and retained owned DNS policies
.\.venv\Scripts\python.exe -m pingo unlock
```

Do not run a kill-switch client in the same host/network namespace as an exit.
Windows protection covers locally originated traffic, not Windows forwarding.
Existing firewall policy can still block permitted traffic. Administrators can
modify or bypass these protections. Windows hard termination may leave an adapter
or route state requiring manual cleanup.

Pingo removes its own routes in reverse order on normal exit, Ctrl+C, SIGTERM,
setup failure, or exhausted reconnection attempts. Peer inactivity (30 seconds)
triggers recovery while TUN, routing, DNS and protection stay in place.
It closes its nonpersistent TUN,
which removes that interface. It never overwrites pre-existing routes. Cleanup
failures are reported with exact recovery commands. Keep the terminal/log visible.
SIGKILL, a crash, or power loss can bypass cleanup: the TUN routes disappear with
the device, but the added outer peer `/32` route may remain. Record `ip -4 route`
before starting; remove only Pingo's added peer host route if needed. Do not
change routing concurrently while a VPN session runs.
