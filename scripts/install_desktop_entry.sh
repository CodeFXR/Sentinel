#!/usr/bin/env bash
# Install Sentinel desktop launcher and multi-size Lanczos icons into the current
# user's XDG directories. Uses a direct absolute icon path (`sentinel-gui.png`)
# so GNOME/KDE icon themes or legacy `sentinel` theme icons can never shadow it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_PATH="${1:-${REPO_ROOT}/crates/sentinel-gui/target/release/sentinel-gui}"

if [ ! -x "${BIN_PATH}" ]; then
    echo "ERROR: sentinel-gui binary not found at ${BIN_PATH}" >&2
    exit 1
fi

APP_DIR="${HOME}/.local/share/applications"
mkdir -p "${APP_DIR}"

for sz in 48 64 96 128 256; do
    ICON_DIR="${HOME}/.local/share/icons/hicolor/${sz}x${sz}/apps"
    mkdir -p "${ICON_DIR}"
    SRC_ICON="${REPO_ROOT}/assets/icons/sentinel-${sz}.png"
    if [ ! -f "${SRC_ICON}" ]; then
        SRC_ICON="${REPO_ROOT}/assets/sentinel.png"
    fi
    install -m 0644 "${SRC_ICON}" "${ICON_DIR}/sentinel-gui.png"
done

ICON_ABS="${HOME}/.local/share/icons/hicolor/256x256/apps/sentinel-gui.png"

cat > "${APP_DIR}/sentinel-gui.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Sentinel
Comment=DoD CAC and Smart Card Manager for Linux
Exec=${BIN_PATH}
Icon=${ICON_ABS}
Terminal=false
Categories=Security;System;Utility;
StartupWMClass=sentinel-gui
StartupNotify=true
EOF

chmod 0644 "${APP_DIR}/sentinel-gui.desktop"

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
fi

echo "Installed Sentinel desktop entry (${APP_DIR}/sentinel-gui.desktop) with direct icon (${ICON_ABS})."

# Warn if any older Sentinel v2 desktop entries or scalable SVG icons exist that could duplicate menu items.
for stale in "${APP_DIR}"/*sentinel*.desktop "${HOME}/.local/share/icons/hicolor/scalable/apps/"*sentinel*; do
    if [ -e "${stale}" ] && [ "${stale}" != "${APP_DIR}/sentinel-gui.desktop" ]; then
        echo "NOTICE: Legacy Sentinel launcher/icon found: ${stale}"
    fi
done
