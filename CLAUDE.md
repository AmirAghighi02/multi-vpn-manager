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
- **The .deb is built locally**, not by GitHub: `packaging/build-deb.sh X.Y.Z dist` ->
  `dist/multi-vpn-manager_X.Y.Z_all.deb` (check it with `dpkg-deb -f <deb> Version`).
- **Releases are published manually**, uploading the local .deb, without running the GitHub workflow
  (`.github/workflows/release.yml` fires on any pushed `v*` tag, and a tag created through the release API
  can fire it too). By default Claude only prepares the bump commit, tag and local .deb and prints the
  commands for the user. Claude pushes, tags remotely and creates the release only when the user asks for
  exactly that in the live session; an earlier approval does not carry over.
- Steps for a manual release (all from the main checkout, `dist/` stays untracked):
  1. Feature branch merged into main with `git merge --ff-only`, then `git push origin main`.
  2. Bump `VERSION` (new feature = minor, fix = patch), `python3 -m py_compile mvm.py`, `bash -n packaging/build-deb.sh`.
  3. `git commit -am "Bump to X.Y.Z"`, `git tag -a vX.Y.Z -m "..."`, `git push origin main`. The tag is not pushed yet.
  4. `./packaging/build-deb.sh X.Y.Z dist`, then `dpkg-deb -f dist/multi-vpn-manager_X.Y.Z_all.deb Version`.
     Do not use a shell glob such as `dist/*X.Y.Z*` in an `&&` chain: zsh aborts the chain when it matches nothing.
  5. Publish with the workflow switched off, and switch it back on whatever happens:
     `gh workflow disable release` -> `git push origin vX.Y.Z` ->
     `gh release create vX.Y.Z dist/multi-vpn-manager_X.Y.Z_all.deb --verify-tag --title "Multi-VPN Manager X.Y.Z" --notes "..."` ->
     `gh workflow enable release`.
  6. Check that no run started for the tag (`gh run list --workflow release --limit 3`; the newest run must be an older
     tag) and that the release has the .deb (`gh release view vX.Y.Z --json assets`).
- Install locally with `sudo apt install ./dist/multi-vpn-manager_X.Y.Z_all.deb` (the user runs it; sudo asks
  for a password).
- Never push to main, force-push or merge unless the user asks for it in the live session (a release needs the
  ff-only merge and the push of main above). Feature work goes on a branch.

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
