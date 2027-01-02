%global debug_package %{nil}

Name:           sentinel-core
Version:        0.1.0~rc.2
Release:        1%{?dist}
Summary:        Headless DoD CAC/PIV authentication, trust, and diagnostics engine for Linux
License:        Apache-2.0
URL:            https://github.com/CodeFXR/Sentinel
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust >= 1.85

# Strictly headless runtime dependencies: zero GTK, Slint, X11, Wayland, or Polkit deps.
Requires:       glibc
Requires:       openssl
# PC/SC, OpenSC, and SSSD stay Recommends so headless servers using only SSH authorized_keys, remote-sudo, or trust commands stay minimal.
Recommends:     sentinel-dod-pki
Recommends:     pcsc-lite
Recommends:     pcsc-lite-libs
Recommends:     pcsc-lite-ccid
Recommends:     opensc
Recommends:     p11-kit
Recommends:     sssd
Recommends:     sssd-tools
Recommends:     ca-certificates

%description
Sentinel Core provides the headless native Rust CLI (`sentinel`) for DoD Common
Access Card (CAC) and federal PIV management on Linux servers and workstations.
Includes platform/FIPS diagnostics, hash-chained security auditing, DoD PKI trust
orchestration, OpenSSH/remote-sudo smart card workflows, and SSSD/PAM integration
without any desktop GUI dependencies.

%prep
%autosetup -n sentinel-%{version}

%build
# Offline reproducible builds expect vendored crates configured in .cargo/config.toml
if [ -d vendor ]; then
    cargo build --release --offline --locked -p sentinel-cli
else
    cargo build --release --locked -p sentinel-cli
fi

%install
rm -rf %{buildroot}
install -D -m 0755 target/release/sentinel %{buildroot}%{_bindir}/sentinel
install -d -m 0750 %{buildroot}%{_localstatedir}/log/sentinel
install -d -m 0755 %{buildroot}%{_sysconfdir}/sentinel

%files
%license LICENSE NOTICE
%doc README.md
%{_bindir}/sentinel
%dir %attr(0750, root, root) %{_localstatedir}/log/sentinel
%dir %attr(0755, root, root) %{_sysconfdir}/sentinel

%changelog
* Fri Jan 01 2027 CodeFXR <support@codefxr.com> - 0.1.0~rc.2-1
- Hardened rc.2 pre-release: Apache-2.0 license with NOTICE, verified session-bind PIN cache scoping, unconditional refusal of protocol LOCK/UNLOCK/REMOVE_ALL, control-socket policy ceiling, lockout interlocks, compile-time DoD root pinning, DoD ID intermediate scoping, CRL anti-replay, and timestamp_timeout=0 remote-sudo default

* Thu Dec 31 2026 CodeFXR <support@codefxr.com> - 0.1.0~rc.1-1
- First pre-release: DoD PKI lifecycle, PC/SC card/PIN tools, Zero Trust PKCS#11 SSH agent, pam_rssh and pam_ssh_agent_auth remote sudo, SSSD/PAM/GDM auto-detection, Cockpit CAC, Polkit PC/SC, and Dread Ledger audit chain

* Tue Dec 29 2026 CodeFXR <support@codefxr.com> - 0.1.0-1
- Initial clean-slate pure-Rust headless sentinel-core package (Phase 0)
