# multi-vpn-manager (`mvm.py`)

A single-file terminal control center for **split-tunnel VPNs** on Linux:

- **NetworkManager VPNs from the GUI**: OpenVPN, L2TP/IPsec, WireGuard and other NM plugin types
- **sshuttle** tunnels ("VPN over SSH")

Only the IPs/CIDRs you list go through each tunnel. A VPN **never becomes your default route**,
and it stays out of the way of other VPNs on the machine (Windscribe, ExpressVPN, v2ray/xray,
sing-box, clash, WireGuard, plain openvpn, …).

```
python3 mvm.py          # colourful TUI (offers to install textual + rich into ./.venv)
python3 mvm.py doctor   # troubleshooting; works with no packages installed
```

---

## Features

| Area | What you get |
|---|---|
| **Discovery** | Lists every VPN defined in the GUI (NetworkManager) plus your sshuttle profiles. Press `a` to *adopt* a GUI VPN. |
| **Routes** | Each VPN has its own list of IPs, CIDRs, **IP ranges** and **hostnames** that go through it. Edit the list in the TUI, or import a `.txt` file. |
| **Hostnames** | Entries like `git.example.com` are resolved to IPs when routes are applied, then re-resolved every `dns_refresh` seconds (default 300). If the IPs change, the routes of a running VPN are re-applied automatically. sshuttle VPNs get a notice instead, because sshuttle only reads its routes at start. |
| **Health probes** | Per VPN: `host:port` (TCP), `http(s)://url` (HTTP; any status below 500 counts as reachable) or `ping:host`. They're checked every `probe_interval` seconds while the VPN is up. A VPN whose tunnel is up but whose target doesn't answer shows as **◍ DEGRADED**. |
| **Notifications** | Desktop notifications (`notify-send`) when a VPN drops, loses routes, has a failing probe or recovers, and for autostart results. They can be turned off globally (Settings) or per VPN (Edit → notify). Up/down that you start yourself doesn't trigger them. |
| **Event timeline** | Up, down, drop, lost routes, recovery, probe and DNS changes, and config edits, logged in `state/events.jsonl`. Shown on the dashboard and in each VPN's detail panel, together with a latency sparkline. |
| **Export / import** | A JSON bundle of configs, **no secrets** by default. Machine-specific fields (profile UUIDs, autostart) are dropped. Options strip routes/probes or SSH hosts/hostnames. On import, VPNs are linked to local GUI profiles by name. **`+ credentials`** makes a full, encrypted backup: the whole NetworkManager profile, its key/certificate files and every secret, including those kept in the desktop keyring, and restores all of it on another machine (see below). |
| **Up / down / restart** | `nmcli` brings the GUI profile up, then the routes are added. For sshuttle, the process is started and watched. |
| **Credentials** | Read from the GUI profile: shows whether each secret is saved in the profile, kept in the keyring, or asked every time, and whether it's actually stored. `s` saves all secrets into the profile **in one call**, because writing them one by one makes NetworkManager erase the earlier ones. Values are never shown or logged. |
| **Status / analysis** | Interface, local IP, gateway, uptime, traffic and rate sparkline. Route health checks where each IP *really* goes right now (`ip route get`). |
| **Routing map** | A tree of VPN → routes → actual path. Flags IPs claimed by two VPNs. Also shows the other VPNs and the default route. |
| **Logs** | Each VPN has its own log (`logs/<vpn>.log`), shown next to the matching journal lines from NetworkManager, the openvpn/l2tp plugins, pppd, xl2tpd, charon and sshuttle. The log updates live in the TUI. |
| **Troubleshoot** | Grouped checks, each with a hint. Many have a one-key fix (`f`): install the sudoers rule, set never-default, re-apply routes, store secrets. Deep mode also checks that the server is reachable, SSH key login, Python on the sshuttle remote, and gateway ping. |
| **Other VPNs** | Detects Windscribe, ExpressVPN, NordVPN, Mullvad, WARP, Tailscale, v2ray/xray, sing-box, clash/mihomo, Hiddify, NekoRay, plain openvpn, other sshuttle processes and unknown tun/ppp/wg interfaces. Says which one owns the default route. |
| **Autostart** | Optional per VPN, through a `systemd --user` unit (`multi-vpn-manager@<vpn>.service`, with retries at login). |
| **Colours** | 24-bit true colour by default, even over SSH, tmux or screen where `COLORTERM` is lost. Override with `--colors truecolor/256/16`, `MVM_COLORS=…` or the Settings tab. `mvm colors` prints a test strip. |

## Requirements

- Linux with **Python 3.10+**
- **NetworkManager** (`nmcli`) plus the plugins you use:
  `network-manager-openvpn-gnome`, `network-manager-l2tp-gnome`, …
- `iproute2` (`ip`) and `sudo`
- Optional: `sshuttle` (for SSH tunnels), `journalctl` (for system logs), `systemd --user` (for autostart)
- The TUI uses the Python packages `textual` and `rich`. `bootstrap` installs them into `./.venv`; the CLI works without them.
- `export --credentials` / importing such a backup also needs `cryptography`, `jeepney` and `secretstorage`. The .deb depends on the apt packages `python3-cryptography`, `python3-jeepney` and `python3-secretstorage`, so nothing is downloaded at runtime. From a git checkout they are pip-installed into `./.venv` the first time you use the option (or `sudo apt install` those three).

```bash
sudo apt install network-manager network-manager-openvpn-gnome network-manager-l2tp-gnome sshuttle python3-venv
```

## Install (copy anywhere)

```bash
mkdir -p ~/multi-vpn-manager && cd ~/multi-vpn-manager
cp /path/to/mvm.py .
python3 mvm.py doctor             # see what's missing
python3 mvm.py bootstrap          # creates ./.venv with textual + rich
python3 mvm.py sudoers install    # one-time, asks for your sudo password
python3 mvm.py                    # TUI
```

Run it as **your normal desktop user, not with sudo**. NetworkManager secrets live in your session
keyring, and sshuttle uses your SSH keys. Privileged steps run through `sudo -n` and need the sudoers rule.

### The sudoers rule

`mvm sudoers install` checks the file with `visudo` and then writes `/etc/sudoers.d/multi-vpn-manager`.
The rule allows, without a password:

- `ip route *`, `ip -4 route *`, `ip -4 rule *` and `ip link delete *`, used to add and remove routes, rules and leftover ppp links
- sshuttle's own firewall helper, exactly as printed by `sshuttle --sudoers-no-modify`
- `resolvectl dns|domain|revert` on VPN interfaces only (`ppp*`, `tun*`, `tap*`, `wg*`) and `resolvectl flush-caches`, for split DNS
- `tee /etc/hosts` (exactly that file), to pin hostname routes while their VPN is up (see below)

Use `mvm sudoers show` to preview it and `mvm sudoers check` to test it. To remove it: `sudo rm /etc/sudoers.d/multi-vpn-manager`.

> Note (from sshuttle's own docs): anyone allowed to run sshuttle's helper as root can also use it to run other
> commands as root. Only install the rule on a machine where you are the admin anyway.

## Quick start

```bash
python3 mvm.py list                                         # GUI VPNs + managed ones
python3 mvm.py adopt "My Office VPN" --routes-file office-ips.txt
python3 mvm.py new-sshuttle jump --remote user@203.0.113.10:22 --routes-file jump-ips.txt
python3 mvm.py up office            # connect + routes
python3 mvm.py status               # table + details + other VPNs
python3 mvm.py graph                # routing map
python3 mvm.py down office
```

A routes file has one entry per line. `#` comments, commas and spaces are fine.

### Route formats

| Entry | Meaning |
|---|---|
| `192.0.2.22` | one IP (`/32`) |
| `10.20.0.0/16` | CIDR block |
| `10.0.0.5-10.0.0.20` or `10.0.0.5 - 10.0.0.20` | IP range, inclusive |
| `10.0.0.5-20` | shorthand: the last octet changes |
| `10.1.2.*` / `10.1.*.*` | wildcard, the same as `/24` / `/16` |
| `*.example.com` | domain wildcard, **decided per name** (auto, the default): a name goes through the VPN only if the VPN's DNS answers it with a private address (10/8, 172.16/12, 192.168/16, 100.64/10) or knows it while the public DNS does not. Everything else resolves normally, straight, and is not routed. Turn auto off in Settings (`wildcard_auto`) and the wildcard sends every subdomain through the VPN. The bare `example.com` is not covered; list it separately |
| `pam*.example.com`, `*.corp.example.com`, `a?.example.com` | glob: every matching name always goes through the VPN (no auto check). `*` spans dots |
| `!api.example.com`, `!*.public.example.com` | exclude: matching names never go through the VPN (win over every other rule) |
| `git.example.com` | hostname: every IPv4 address it resolves to (`/32` each), refreshed automatically |

Ranges are kept in the config exactly as you wrote them. When routes are applied, each range is split into
the smallest set of CIDR blocks: `10.0.0.5-10.0.0.20` becomes `.5/32 .6/31 .8/29 .16/30 .20/32`. The routing map
shows a range as one node with its blocks underneath. `mvm routes NAME list` shows each range with its expansion.
A range that is exactly one block, such as `10.0.0.0-10.0.0.255`, is saved as that CIDR.
Limits: at most 64 blocks per range, and nothing that covers `0.0.0.0/0`.

## TUI keys

| Key | Action | Key | Action |
|---|---|---|---|
| `1`–`6` | Dashboard · VPNs · Routing map · Logs · Troubleshoot · Settings | `g` | refresh now |
| `u` / `d` / `t` | up / down / restart the selected VPN | `p` | (re)apply routes to a running VPN |
| `e` | edit routes, gateway and options (checked as you type) | `s` | store credentials in the GUI profile |
| `a` | adopt a GUI VPN that isn't managed yet | `n` | new sshuttle profile |
| `o` | toggle autostart | `l` | show logs of the selected VPN |
| `f` | apply the fix of the selected troubleshoot row | `q` | quit |
| `v` | watch the output of the last or running up/down | `h` | hide or unhide the selected VPN row |

**VPN list:** type in the filter box above the list (name, type, state, interface, words in any order). The **hidden** switch shows hidden rows.

**Up / down:** progress appears in the VPN's row as a spinner, and a toast tells you when it's done; press `v` for the full output. *Settings → Up / down progress → popup* brings back the live-log dialog.

**Logs tab:** search box (matches are highlighted), level filter (all / warnings + errors / errors only), and **Next error** to jump between error lines.

**Shared IPs:** the routing map and the detail panel mark ● for the VPN that carries a shared IP right now and ○ for the others claiming it. Press `p` on a VPN to take its shared IPs.

## CLI reference

```
mvm.py                         TUI
mvm.py list                    GUI VPNs + managed profiles
mvm.py status [NAME] [--watch] [--json]
mvm.py up NAME [--retries N] | down NAME | restart NAME | apply NAME
mvm.py routes NAME [list|add ENTRY..|rm ENTRY..|import FILE..|clear]   ENTRY = IP | CIDR | a-b range | a.b.c.*
mvm.py adopt PROFILE [--name N] [--routes-file F]... [--gateway IP]
mvm.py new-sshuttle NAME --remote user@host[:port] [--routes-file F] [--ssh-args "..."]
mvm.py delete NAME             forget it (config -> .deleted; GUI profile untouched)
mvm.py secrets NAME            store credentials in the GUI profile (hidden prompt)
mvm.py doctor [NAME] [--deep] [--fix] [--json]
mvm.py logs NAME [-n 80] [-f] [-j]      -j adds the system journal lines
mvm.py probes NAME [list|add T..|rm T..|run]   T = host:port | http(s)://url | ping:host
mvm.py dns [NAME]              resolve the hostnames in route lists now, report changed IPs
mvm.py export [NAMES..] [-o FILE] [--strip-routes] [--strip-hosts] [--credentials [--no-encrypt]]
mvm.py import FILE [--overwrite] [--dry-run]     reads plain and encrypted bundles
mvm.py graph | foreign | colors
mvm.py autostart NAME on|off
mvm.py sudoers [install|show|check]
mvm.py bootstrap
mvm.py --colors truecolor|256|16 ...
```

## How it stays out of other VPNs' way

When a VPN comes up:

1. `ipv4/ipv6.never-default=yes` is set on the GUI profile, and any default route the server pushes through the tunnel is deleted.
2. Existing `/32` routes for your IPs are removed from the tables listed in *Settings → clean tables*
   (default `main, windscribe`). These are, for example, the exclusion routes Windscribe adds.
3. Each IP gets a route through the tunnel in `main`, using the PPP peer as gateway, or a device route on tun.
4. It also gets a policy rule, `to <IP> lookup main priority 30`, so another VPN's policy routing
   (ExpressVPN's fwmark tables, WireGuard full-tunnel setups, …) can't take the IP over.
5. If you re-apply routes to a running VPN, routes you have since removed from its config are deleted too.
6. Everything it added is recorded in `state/<vpn>.json`. **Down removes only those routes and rules.**
   If another VPN that's still up claims the same IPs, they are handed back to it.
7. Hostnames in the route list are pinned in `/etc/hosts` (lines tagged `# mvm:<vpn>`) and unpinned on down.
   Windscribe's firewall (and other VPNs' DNS-leak protection) drops DNS queries to every resolver except its own,
   which includes the VPN's DNS server. The routes still work, but the name would not resolve. The pin means the name
   never needs that DNS server. Turn it off with `"hosts_pin": false` in `settings.json`.
   If `mvm doctor` says the sudoers rule is out of date, run `mvm sudoers install` again.
8. When another VPN app is detected, NetworkManager VPNs are attached to a dummy interface instead of your network card
   (the NM connection `mvm-anchor`, interface `mvm0`, with no addresses and no routes).
   NetworkManager normally lists a VPN as a connection *of your network card*. Windscribe names the current network
   after `nmcli … c show`, so it sees the network change to the VPN's name and reconnects its tunnel, blocking all
   traffic for a few seconds, on every VPN up and every VPN down. With the anchor, the network card keeps its own name.
   NetworkManager then no longer adds the route to the VPN server itself, so mvm adds one through the physical gateway,
   but only if the server would otherwise go into another VPN's tunnel. It's removed on down.
   Set `"nm_anchor"` in `settings.json` to `always`, `never` or `auto` (the default). To remove the anchor:
   `nmcli connection delete mvm-anchor`.

Also:

- L2TP often leaves `ppp0` behind after disconnecting. It is removed if it's still there.
- The tunnel interface is found from the VPN's own IPv4 address. NetworkManager's `GENERAL.IP-IFACE` field is not used, because for a VPN it reports the physical network card.

### Full backup with credentials

`mvm export --credentials -o backup.json` (or **+ credentials** in the TUI's Export dialog) saves, for every NetworkManager VPN:

- the mvm config (routes, probes, options),
- the **whole NetworkManager profile**: OpenVPN, L2TP/IPsec, WireGuard or any other VPN plugin,
- **every secret**, wherever it lives: stored in the profile, or held by the desktop keyring (GNOME Keyring, KWallet, KeePassXC).
  Secrets are read the way NetworkManager itself reads them (its D-Bus API, which asks your session's secret agent). If the agent
  does not answer, the keyring is searched directly with the attributes NetworkManager uses. A secret set to *always ask* is not
  stored anywhere, so it can only be reported as missing,
- the **key and certificate files** the profile points to (OpenVPN `ca` / `cert` / `key` / `tls-auth`, L2TP and 802.1x certificates).

The file is **always encrypted** (scrypt key derivation, AES-256-GCM, authenticated header) with a passphrase of 8+ characters, asked
twice, or taken from `MVM_BACKUP_PASSPHRASE` for scripts. It is written with mode 600. `--no-encrypt` writes plain text and says so.
Run it as your normal desktop user, inside your desktop session: that is where the keyring and the secret agent are.

`mvm import backup.json` recreates what is missing on the new machine (`--dry-run` shows the plan first):

- the NetworkManager profile, keeping its UUID,
- the key/certificate files, into `certs/<vpn>/` next to the other data (private, mode 600) with the profile re-pointed at them,
- keyring secrets **back into the keyring**, with the same attributes NetworkManager's agents use, so they are found like the originals
  (a locked keyring asks you to unlock it),
- the mvm config, linked to the restored profile.

An existing profile is left alone unless you pass `--overwrite` (then it is updated in place). A different profile that has the same
name is refused, never deleted. Plain exports made without `--credentials` still import as before.

Treat the backup like the VPN itself: anyone with the file and the passphrase can connect as you.

## Files (next to `mvm.py`)

```
configs/<vpn>.json   routes + options (backups in backups/, deleted -> .json.deleted)
state/<vpn>.json     what is currently applied (iface, gateway, routes, rules, sshuttle pid)
state/<vpn>.probes.json  last health-probe results
state/events.jsonl   event timeline
state/dns-cache.json resolved hostnames
logs/<vpn>.log       per-VPN log (rotated at 1 MB)
certs/<vpn>/         key / certificate files restored from a backup with credentials (mode 600)
.mvm.json            settings
.venv/               textual + rich (created by bootstrap)
```

Example `configs/office.json`:

```json
{
  "name": "office",
  "kind": "nm-openvpn",
  "nm_uuid": "aab20b0d-....",
  "nm_name": "My Office VPN",
  "routes": ["10.20.0.0/16", "192.0.2.22/32"],
  "gateway": "auto",
  "autostart": false,
  "never_default": true,
  "ssh_remote": "",
  "ssh_args": "",
  "note": "",
  "probes": ["192.0.2.22:9000", "https://intranet.example/health"],
  "notify": true
}
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `sudo: a password is required` | `python3 mvm.py sudoers install` |
| Asked for the VPN password or PSK at every boot | `s` in the TUI, or `mvm secrets NAME`: stores **all** secrets in the profile |
| IP still goes out the normal connection | Troubleshoot → route health → `f` (re-apply). If another VPN uses its own routing table, add that table to *clean tables* in Settings. |
| sshuttle exits immediately | `mvm doctor NAME --deep`: SSH key login (use `ssh-copy-id`), Python on the remote, sudoers rule |
| Colours look banded or peach | `python3 mvm.py colors`; start with `--colors truecolor`, or `--colors 256` if the terminal has no 24-bit support |
| No journal lines in Logs | `sudo usermod -aG systemd-journal $USER`, then log out and back in |

### How wildcard / glob domains work

The domain behind a wildcard (`example.com`) is set as a systemd-resolved routing domain on the VPN interface, pointing at a small local forwarder (`mvm dnsproxy`, started by `up` / `apply`, stopped by `down`). For every name it decides: **via the VPN** (forwarded to the VPN's DNS, and each IPv4 answer is routed through the tunnel before the reply, `/32` + policy rule) or **direct** (forwarded to the system's normal DNS, nothing routed). Precedence: `!exclude`, then exact names and globs, then the bare wildcard (auto). Decisions are cached for 5 minutes and shown in the **Routing map** tab: one list of names via the VPN, one of names kept direct, each with its reason.

### Full probe

`Full probe` (VPNs tab, or key `x`; CLI: `mvm fullprobe NAME`) tests everything a VPN is supposed to carry, in one go, and streams the result:

- **tunnel**: the interface is up and the gateway answers.
- **dns**: each DNS server of the VPN is reached through the tunnel and answers.
- **route**: every IP / CIDR / range entry. All its prefixes must really leave through the tunnel (`ip route get`), then sample hosts (first / middle / last) are tried with ping, then TCP 443/80/22 (a refused connection still proves the path).
- **host**: every hostname is resolved through the VPN's DNS, then each IP is path- and reachability-checked.
- **domain**: for wildcards and globs, every name that has gone through the VPN so far is re-resolved the way the system does it (resolver, forwarder, VPN DNS) and checked the same way. Names kept direct are not probed. Open the sites first, so names are discovered.

`✖` = wrong path / does not resolve, `⚠` = routed but silent or a fake-IP answered, `•` = note (e.g. a sparse range). The last result is kept in `state/<vpn>.full.json`, and the summary is added to the events timeline. `mvm fullprobe` exits 1 when anything failed.
