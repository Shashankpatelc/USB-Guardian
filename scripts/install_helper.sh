#!/usr/bin/env bash
# Install the USB Guardian privileged helper (run with sudo).
#
# This is the only script in the project that needs root, and it changes a small,
# auditable set of things:
#   /usr/local/lib/usbguardian_helper.py
#   /etc/systemd/system/usbguardian-helper.service
#   the 'usbguardian' system group, and your user's membership in it
# Nothing here installs USBGuard, changes USB policy, or touches the database.
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "This script must run as root: sudo bash scripts/install_helper.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$SCRIPT_DIR/usbguardian_helper.py"
TARGET_DIR="/usr/local/lib/usbguardian"
TARGET="$TARGET_DIR/usbguardian_helper.py"
UNIT="/etc/systemd/system/usbguardian-helper.service"
SOCKET_DIR="/run/usbguardian"
GROUP="usbguardian"

[ -f "$SOURCE" ] || { echo "helper source not found: $SOURCE" >&2; exit 1; }

echo "This will install the USB Guardian privileged helper."
echo "It lets members of the '$GROUP' group authorize/deauthorize USB ports via sysfs."
read -r -p "Continue? [y/N] " answer
case "${answer,,}" in y|yes) ;; *) echo "Aborted."; exit 1 ;; esac

if ! getent group "$GROUP" >/dev/null; then
  groupadd --system "$GROUP"
  echo "Created system group '$GROUP'."
fi

# Add the invoking user (the one who called sudo) to the group if we can tell.
INVOKER="${SUDO_USER:-}"
if [ -n "$INVOKER" ] && [ "$INVOKER" != "root" ]; then
  if id -nG "$INVOKER" | tr ' ' '\n' | grep -qx "$GROUP"; then
    echo "'$INVOKER' is already in '$GROUP'."
  else
    usermod -aG "$GROUP" "$INVOKER"
    echo "Added '$INVOKER' to '$GROUP'. Log out and back in for it to take effect."
  fi
fi

install -d -m 0755 "$TARGET_DIR"
install -m 0755 -o root -g root "$SOURCE" "$TARGET"

cat >"$UNIT" <<UNITEOF
[Unit]
Description=USB Guardian privileged helper (sysfs USB authorization)
Documentation=file://$TARGET
After=local-fs.target

[Service]
Type=simple
User=root
Group=root
RuntimeDirectory=usbguardian
RuntimeDirectoryMode=0750
ExecStart=/usr/bin/python3 $TARGET --socket $SOCKET_DIR/helper.sock --group $GROUP
Restart=on-failure
RestartSec=2
# Hardening: the helper needs write access to sysfs only.
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=no
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=CAP_DAC_OVERRIDE
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
UNITEOF

systemctl daemon-reload
systemctl enable --now usbguardian-helper.service
sleep 1
systemctl --no-pager --lines=5 status usbguardian-helper.service || true

echo
echo "Helper installed. Verify from your user account with:"
echo "    ./scripts/usbguardian.sh check"
echo
echo "To remove it later:"
echo "    sudo systemctl disable --now usbguardian-helper.service"
echo "    sudo rm -f $UNIT $TARGET && sudo systemctl daemon-reload"
