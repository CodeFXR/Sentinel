<div align="center">
  <img src="assets/sentinel.png" alt="Sentinel" width="220" />

  <h1>Sentinel</h1>

  <p><strong>DoD CAC smart card login and Zero Trust SSH for Linux.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Rust-1.85%2B-00ADD8?style=flat-square" alt="Rust 1.85+" />
    <img src="https://img.shields.io/badge/License-Apache--2.0-00ADD8?style=flat-square" alt="Apache-2.0 License" />
    <img src="https://img.shields.io/badge/Pre--Release-v0.1.0--rc.2-00ADD8?style=flat-square" alt="v0.1.0-rc.2" />
  </p>

  <p>
    <a href="#install">Install</a> &middot;
    <a href="#quick-start">Quick Start</a> &middot;
    <a href="#limitations-and-rollback">Limitations &amp; Rollback</a> &middot;
    <a href="SECURITY.md">Security</a> &middot;
    <a href="https://github.com/CodeFXR/Sentinel/releases">Releases</a>
  </p>
</div>

---

Sentinel configures DoD CAC and PIV smart card login on Linux workstations and headless servers. It manages DoD CA trust anchors, SSSD and PAM login rules, browser PKCS#11 modules, and an optional SSH signing agent that prompts for your CAC PIN on your workstation before signing SSH logins or remote `sudo` challenges.

The `sentinel-core` binary is written in Rust with zero desktop GUI dependencies. At runtime it orchestrates standard system utilities (`openssl`, `pcscd`, `opensc`, `sssd`, `sshd`, `sudo`, and `authselect` or `pam-auth-update`) and dynamically loads system-owned OpenSC PKCS#11 and OpenSSL `libcrypto` shared libraries.

Automated CI tests package installs and smoke checks on Rocky Linux 9 and Ubuntu 24.04 (`x86_64`). Code paths also target RHEL 9/10, Rocky Linux 10, AlmaLinux 9/10, Fedora 40+, Ubuntu 22.04/26.04, and Debian 12+, though those releases are not yet tested automatically in CI.

<a id="install"></a>
## Install

Download packages, `SHA256SUMS`, and `SHA256SUMS.sigstore.json` from [GitHub Releases](https://github.com/CodeFXR/Sentinel/releases).

| Package | Install on | Role |
| --- | --- | --- |
| `sentinel-dod-pki` | Servers and workstations | Versioned DoD Root and Intermediate CA certificate bundle (`noarch` / `all`) |
| `sentinel-core` | Servers and workstations | Headless `sentinel` CLI for trust, card/PIN tools, SSH, remote `sudo`, SSSD/PAM logon, and `doctor` |
| `sentinel` | Workstations (optional) | Native desktop app (`sentinel-gui`), desktop launcher, and icons |

### Verify before installing

Local RPM and DEB packages are not yet GPG-signed by a distribution repository. Always verify `SHA256SUMS` against the pinned GitHub Actions Cosign identity and check file hashes before running `dnf` or `apt` as root:

```bash
TAG="<release-tag>" # e.g. v0.1.0-rc.2

cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/CodeFXR/Sentinel/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS

sha256sum -c --ignore-missing SHA256SUMS
```

### Install packages

Fedora, RHEL, Rocky, and AlmaLinux:

```bash
sudo dnf install ./sentinel-dod-pki-*.rpm \
                 ./sentinel-core-*.rpm \
                 ./sentinel-0.*.rpm
```

Ubuntu and Debian:

```bash
sudo apt install ./sentinel-dod-pki_*.deb \
                 ./sentinel-core_*.deb \
                 ./sentinel_*.deb
```

On headless servers, install only `sentinel-dod-pki` and `sentinel-core`.

<a id="quick-start"></a>
## Quick start

### Workstation

Install the DoD trust anchors, check your card, configure local smart card login, start the strict timeout-0 background agent, and route a trusted server through it:

```bash
sudo sentinel trust install --sssd-ca-db
sentinel card info
sudo sentinel host configure --mode local --user "$USER" --edipi <10-digit-EDIPI>
sentinel desktop autostart-enable --pin-timeout 0
sentinel ssh init-client --host <server-ip> --user <admin> --remote-sudo --sentinel-agent
sentinel-gui
```

Run `sentinel card info --show-ids` if you need to display your unmasked 10-digit EDIPI for the `--edipi` argument. Routing a host with `--remote-sudo` adds `ForwardAgent yes` scoped to that specific host entry in `~/.ssh/config.d/`. Only route servers you trust and keep the agent timer at `0` so a compromised remote host cannot silently reuse a cached PIN.

### Headless server

Install the DoD trust store, configure OpenSSH public key authentication, enable remote CAC `sudo` (which defaults to `Defaults timestamp_timeout=0` so every `sudo` command requests a fresh signature), and verify the host:

```bash
sudo sentinel trust install --sssd-ca-db
sudo sentinel ssh init-server --mode local-keys
sudo sentinel ssh enable-remote-sudo --mode local-keys
sentinel doctor
```

Provision each administrator's CAC public key as root under `/etc/ssh/authorized_keys/<user>` (`0755` directory, `0644` file, owned by `root:root`) when using `--mode local-keys`, or use `--mode sssd` on AD/IdM-joined hosts.

## Workstation app

Open **Sentinel** from your application menu or run `sentinel-gui` to inspect your card status, certificates, and recent signing activity. Open **Admin Tools** inside the app to manage the background `systemd --user` agent, route SSH servers, register native browser NSS databases, or toggle lock-on-removal.

<a id="limitations-and-rollback"></a>
## Limitations and rollback

- Per-action CAC PIN prompts apply when connections are routed through Sentinel's SSH agent at timeout `0` and remote `sudo` keeps `timestamp_timeout=0`. The agent uses a single global timeout setting; when that timeout is raised above `0`, cached PINs are isolated per verified OpenSSH `session-bind@openssh.com` hostkey and forwarding state, while unbound callers always prompt.
- Sentinel unconditionally refuses SSH agent protocol `LOCK`, `UNLOCK`, and `REMOVE_ALL` commands (`ssh-add -x/-X/-D`) by design because forwarded remote hosts share the agent socket and could otherwise lock or clear it. Use the Sentinel app (`Lock Agent Now`), card removal, or agent restart to clear cached PINs locally.
- Zero-click GDM smart card auto-detection applies to RHEL and Fedora local optional configurations. AD and IdM hosts use GDM switchable authentication where supported by the desktop shell.
- Lock-on-removal is opt-in and verified on GNOME desktop sessions (`gsettings` + `loginctl lock-session`).
- Browser NSS setup applies to native Firefox and Chromium-family profiles. Snap and Flatpak Firefox sandboxes cannot load host PKCS#11 modules directly.
- See [SECURITY.md](SECURITY.md) for the threat model, same-UID local adversary limits, and vulnerability reporting process.

To revert changes made by Sentinel:

```bash
sudo sentinel host rollback
sudo sentinel trust rollback
sudo sentinel ssh disable-remote-sudo
sentinel desktop remove-browsers
```

---

> **Disclaimer:** Unofficial open-source software. Not affiliated with, sponsored by, or endorsed by the U.S. Department of Defense (DoD) or the Defense Information Systems Agency (DISA).

Licensed under the [Apache License 2.0](LICENSE) (see [NOTICE](NOTICE) for trademark and Slint Royalty-free 2.0 desktop UI attribution).

Desktop UI built with [Slint](https://slint.dev/).

<p align="center">&copy; 2026 CodeFXR. All rights reserved.</p>
