#!/usr/bin/env bash
# Build multi-vpn-manager_<version>_all.deb from the repository.
#   packaging/build-deb.sh [VERSION] [OUTDIR]
# VERSION defaults to the VERSION constant in mvm.py. Output defaults to ./dist.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG=multi-vpn-manager
VERSION="${1:-$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$ROOT/mvm.py" | head -n1)}"
OUT="${2:-$ROOT/dist}"
[ -n "$VERSION" ] || { echo "could not determine version" >&2; exit 1; }

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PAYLOAD="$STAGE/payload"

install -d "$PAYLOAD/DEBIAN" \
           "$PAYLOAD/usr/lib/$PKG" \
           "$PAYLOAD/usr/bin" \
           "$PAYLOAD/usr/share/applications" \
           "$PAYLOAD/usr/share/icons/hicolor/scalable/apps" \
           "$PAYLOAD/usr/share/doc/$PKG"

install -m 0644 "$ROOT/mvm.py" "$PAYLOAD/usr/lib/$PKG/mvm.py"
# stamp the packaged copy so the TUI/exports report the package version
sed -i "s/^VERSION = \".*\"/VERSION = \"$VERSION\"/" "$PAYLOAD/usr/lib/$PKG/mvm.py"
grep -q "^VERSION = \"$VERSION\"" "$PAYLOAD/usr/lib/$PKG/mvm.py" || { echo "could not stamp VERSION" >&2; exit 1; }
install -m 0644 "$ROOT/mvm.svg" "$PAYLOAD/usr/lib/$PKG/mvm.svg"
install -m 0644 "$ROOT/mvm.svg" "$PAYLOAD/usr/share/icons/hicolor/scalable/apps/$PKG.svg"
install -m 0644 "$ROOT/README.md" "$PAYLOAD/usr/share/doc/$PKG/README.md"

cat > "$PAYLOAD/usr/bin/mvm" <<'SH'
#!/bin/sh
exec python3 /usr/lib/multi-vpn-manager/mvm.py "$@"
SH
chmod 0755 "$PAYLOAD/usr/bin/mvm"

# Launcher for the menu entry. Every GNOME Terminal window shares the app ID org.gnome.Terminal, so the
# dock shows the terminal icon. A gnome-terminal-server of our own, with our own app ID, gives the window
# that ID instead; the .desktop file's StartupWMClass matches it, so the dock shows the mvm icon.
cat > "$PAYLOAD/usr/lib/$PKG/mvm-launch" <<'SH'
#!/bin/sh
# usage: mvm-launch TITLE [MVM-ARGS...]
APP=io.github.amiraghighi02.MultiVpnManager
GEOM=170x48
TITLE="${1:-Multi-VPN Manager}"
[ $# -gt 0 ] && shift
SERVER=/usr/libexec/gnome-terminal-server
CLIENT=gnome-terminal.real                      # Ubuntu's gnome-terminal is a wrapper that always spawns a new server
command -v "$CLIENT" >/dev/null 2>&1 || CLIENT=gnome-terminal

has_owner() {
    gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
        --method org.freedesktop.DBus.NameHasOwner "$APP" 2>/dev/null | grep -q true
}

if [ -x "$SERVER" ] && command -v gdbus >/dev/null 2>&1 && command -v "$CLIENT" >/dev/null 2>&1; then
    if ! has_owner; then
        setsid "$SERVER" --app-id "$APP" </dev/null >/dev/null 2>&1 &
        i=0
        while [ $i -lt 50 ] && ! has_owner; do sleep 0.1; i=$((i + 1)); done
    fi
    if has_owner; then
        exec "$CLIENT" --app-id "$APP" --hide-menubar --title="$TITLE" --geometry="$GEOM" -- mvm "$@"
    fi
fi
# no gnome-terminal-server: a plain terminal (terminal icon)
if command -v gnome-terminal >/dev/null 2>&1; then
    exec gnome-terminal --hide-menubar --title="$TITLE" --geometry="$GEOM" -- mvm "$@"
fi
exec x-terminal-emulator -e mvm "$@"
SH
chmod 0755 "$PAYLOAD/usr/lib/$PKG/mvm-launch"

# The .desktop file is named after the window's app ID (see mvm-launch): on Wayland, GNOME Shell matches a
# window to its launcher by that name, so the window opens under the pinned icon instead of adding a second one.
APP_ID=io.github.amiraghighi02.MultiVpnManager
cat > "$PAYLOAD/usr/share/applications/$APP_ID.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Multi-VPN Manager
GenericName=VPN control center
Comment=Split-tunnel NetworkManager VPNs + sshuttle
Icon=multi-vpn-manager
Exec=/usr/lib/multi-vpn-manager/mvm-launch "Multi-VPN Manager" --colors truecolor
Terminal=false
StartupWMClass=io.github.amiraghighi02.MultiVpnManager
Categories=Network;
Keywords=vpn;openvpn;l2tp;sshuttle;routes;network;
StartupNotify=true
Actions=doctor;status;

[Desktop Action doctor]
Name=Troubleshoot (deep doctor)
Exec=/usr/lib/multi-vpn-manager/mvm-launch "mvm doctor" --pause doctor --deep

[Desktop Action status]
Name=Status
Exec=/usr/lib/multi-vpn-manager/mvm-launch "mvm status" status --watch
DESKTOP

INSTALLED_KB="$(du -sk "$PAYLOAD" | cut -f1)"
cat > "$PAYLOAD/DEBIAN/control" <<CONTROL
Package: $PKG
Version: $VERSION
Architecture: all
Maintainer: Amir Aghighi <a.aghighi@paystar.team>
Installed-Size: $INSTALLED_KB
Depends: python3 (>= 3.10), network-manager, python3-venv, python3-cryptography, python3-jeepney, python3-secretstorage
Recommends: sshuttle, libnotify-bin, network-manager-l2tp, network-manager-openvpn
Section: net
Priority: optional
Homepage: https://github.com/AmirAghighi02/multi-vpn-manager
Description: split-tunnel VPN control center (NetworkManager VPNs + sshuttle)
 A terminal UI and CLI that brings up NetworkManager VPNs (OpenVPN, L2TP/IPsec,
 WireGuard) and sshuttle tunnels, routing only the listed IPs/CIDRs/hostnames
 through each one. A VPN never becomes the default route.
 Run "mvm" to start the TUI; on first run it offers to install textual and rich into
 per-user data in ~/.local/share/multi-vpn-manager (MVM_HOME overrides).
CONTROL

install -d "$OUT"
DEB="$OUT/${PKG}_${VERSION}_all.deb"
dpkg-deb --build --root-owner-group "$PAYLOAD" "$DEB" >/dev/null
echo "$DEB"
