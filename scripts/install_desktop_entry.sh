#!/usr/bin/env bash
# Install Sentinel desktop launcher and multi-size Lanczos icons into the current
# user's XDG directories so GNOME/KDE Wayland displays a crisp Sentinel dock icon.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_PATH="${1:-${REPO_ROOT}/crates/sentinel-gui/target/release/sentinel-gui}"

if [ ! -x "${BIN_PATH}" ]; then
    echo "ERROR: sentinel-gui binary not found at ${BIN_PATH}" >&2
    exit 1
fi

APP_DIR="${HOME}/.local/share/applications"
mkdir -p "${APP_DIR}"

for sz in 48 64 128 256; do
    ICON_DIR="${HOME}/.local/share/icons/hicolor/${sz}x${sz}/apps"
    mkdir -p "${ICON_DIR}"
    SRC_ICON="${REPO_ROOT}/assets/icons/sentinel-${sz}.png"
    if [ ! -f "${SRC_ICON}" ]; then
        SRC_ICON="${REPO_ROOT}/assets/sentinel.png"
    fi
    install -m 0644 "${SRC_ICON}" "${ICON_DIR}/sentinel.png"
done

cat > "${APP_DIR}/sentinel-gui.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Sentinel
Comment=DoD CAC and Smart Card Manager for Linux
Exec=${BIN_PATH}
Icon=sentinel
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

echo "Installed Sentinel desktop entry (${APP_DIR}/sentinel-gui.desktop) and multi-size hicolor icons (48/64/128/256)."
