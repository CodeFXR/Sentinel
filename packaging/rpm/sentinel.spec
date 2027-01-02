%global debug_package %{nil}

Name:           sentinel
Version:        0.1.0~rc.2
Release:        1%{?dist}
Summary:        Native desktop DoD CAC and smart card manager for Linux workstations
License:        Apache-2.0
URL:            https://github.com/CodeFXR/Sentinel
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust >= 1.87

Requires:       sentinel-core = %{version}-%{release}
Requires:       sentinel-dod-pki
Requires:       glibc
Requires:       libxkbcommon
Requires:       fontconfig
Requires:       libwayland-client
Requires:       libX11
# Hard-require EGL so Slint's primary FemtoVG renderer works even when weak deps are disabled (software renderer remains fallback).
Requires:       mesa-libEGL
# pinentry and nss-tools stay Recommends: GUI has a built-in fallback PIN dialog, and browser NSS setup is optional.
Recommends:     pinentry-gnome3
Recommends:     nss-tools

%description
Sentinel provides the native desktop workstation application (`sentinel-gui`)
for DoD Common Access Card (CAC) and PIV smart cards on Linux. Includes card
and certificate inspection, Zero Trust PKCS#11 SSH agent controls, background
systemd user service management, browser NSS setup, and lock-on-removal
integration built on top of `sentinel-core`.

%prep
%autosetup -n sentinel-%{version}

%build
cd crates/sentinel-gui
if [ -d vendor ]; then
    cargo build --release --offline --locked
else
    cargo build --release --locked
fi

%install
rm -rf %{buildroot}
install -D -m 0755 crates/sentinel-gui/target/release/sentinel-gui %{buildroot}%{_bindir}/sentinel-gui
install -D -m 0644 packaging/desktop/sentinel-gui.desktop %{buildroot}%{_datadir}/applications/sentinel-gui.desktop
for sz in 48 64 96 128 256; do
    install -D -m 0644 "assets/icons/sentinel-${sz}.png" \
        "%{buildroot}%{_datadir}/icons/hicolor/${sz}x${sz}/apps/sentinel-gui.png"
done

%files
%license LICENSE NOTICE
%doc README.md
%{_bindir}/sentinel-gui
%{_datadir}/applications/sentinel-gui.desktop
%{_datadir}/icons/hicolor/48x48/apps/sentinel-gui.png
%{_datadir}/icons/hicolor/64x64/apps/sentinel-gui.png
%{_datadir}/icons/hicolor/96x96/apps/sentinel-gui.png
%{_datadir}/icons/hicolor/128x128/apps/sentinel-gui.png
%{_datadir}/icons/hicolor/256x256/apps/sentinel-gui.png

%changelog
* Fri Jan 01 2027 CodeFXR <support@codefxr.com> - 0.1.0~rc.2-1
- Hardened rc.2 pre-release: Apache-2.0 license with NOTICE and AboutSlint dialog, hard GUI runtime deps including mesa-libEGL, masked EDIPI/GUID display, and updated zbus/zvariant advisories

* Thu Dec 31 2026 CodeFXR <support@codefxr.com> - 0.1.0~rc.1-1
- Initial native Slint desktop workstation package for Sentinel pre-release
