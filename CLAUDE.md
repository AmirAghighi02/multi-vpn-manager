# multi-vpn-manager (`mvm`)

Single-file Python TUI + CLI (`mvm.py`, Textual/Rich) that brings several NetworkManager VPNs (and sshuttle
tunnels) up side by side and applies per-VPN routes and split DNS. `packaging/build-deb.sh` builds the .deb.

## Checks before committing
- `python3 -m py_compile mvm.py`
- `bash -n packaging/build-deb.sh`
- These are the same checks `.github/workflows/release.yml` runs. There is no test suite beyond them.
- Verify behaviour against live system state read-only only, unless the user asks otherwise.

## Releases
- Release = bump `VERSION` in `mvm.py`, commit titled `Bump to X.Y.Z`, annotated tag `vX.Y.Z`.
- Pushing a `v*` tag runs `release.yml`: it builds the .deb and publishes a GitHub release.
- **The user pushes releases manually.** Claude may prepare the bump commit and tag locally, but must never
  push the tag or the release commit. Print the push command for the user instead.
- Never push to main, force-push or merge. Feature work goes on a branch.

## Commits
- Imperative subject line that says what changes; a body that explains why.
- End with the Co-Authored-By trailer the session provides.

## Data location
- Git checkout: configs, logs and state live next to `mvm.py`.
- System .deb install (`/usr/lib/multi-vpn-manager`, `/usr/bin/mvm`): `~/.local/share/multi-vpn-manager`.
- `MVM_HOME` overrides both. See the `DATA` logic near the top of `mvm.py`.
- Before reading state or logs, check which location the running instance uses (e.g. its `ps` args).
- Never print VPN secrets from configs.

## Privileged operations
- All go through `priv()` (`sudo -n`, needs `mvm sudoers install`). Never add interactive sudo prompts.

## DNS lesson (NetworkManager wipes split DNS)
- NetworkManager owns tun/ppp VPN interfaces. On any DNS change (e.g. another VPN activating) it re-pushes its
  own empty DNS config for them, silently wiping split DNS set via `resolvectl`.
- Anything mvm sets with `resolvectl` must be re-checked and re-applied. See `dns_heal()`, run from the TUI's
  `dns_watch` every 20s and from `mvm dns`.
- Wildcard entries (`*.example.com`) depend on that split DNS plus the local `dnsproxy` forwarder.
- Keep examples generic in this public repo (`*.example.com`, `tun0`): no company, personal or host names,
  emails, IPs or VPN profile names anywhere in code, docs or commits.
