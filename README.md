<div align="center">
  <img src="assets/sentinel.png" alt="Sentinel" width="220" />

  <h1>Sentinel</h1>

  <p><strong>DoD CAC smart card login and Zero Trust SSH for Linux.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Rust-1.85%2B-00ADD8?style=flat-square" alt="Rust 1.85+" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0-00ADD8?style=flat-square" alt="AGPL-3.0 License" />
    <img src="https://img.shields.io/badge/Pre--Release-v0.1.0--rc.1-00ADD8?style=flat-square" alt="v0.1.0-rc.1" />
  </p>

  <p>
    <a href="#install">Install</a> &middot;
    <a href="#quick-start">Quick Start</a> &middot;
    <a href="#workstation-app">Workstation App</a> &middot;
    <a href="https://github.com/CodeFXR/Sentinel/releases">Releases</a>
  </p>
</div>

---

Sentinel brings DoD CAC and PIV smart card sign-in to Linux workstations and servers. It handles DoD certificate trust, local and domain OS login, browser smart card setup, and per-action CAC PIN prompts for SSH and remote `sudo`.

- **Workstation login and lock screen:** Configures SSSD, PAM, and GDM smart card auto-detection with password fallback, plus automatic screen lock when you pull your card.
- **Zero Trust SSH and remote `sudo`:** Prompts for your CAC PIN directly on your workstation before signing each SSH login or remote `sudo` command, with optional per-server timers.
- **Desktop app and background agent:** Native desktop app to view your card and certificates, toggle the background `systemd --user` agent, and configure Firefox and Chromium browsers.
- **Headless server CLI:** Pure-Rust `sentinel` binary with zero desktop dependencies for configuring DoD trust stores, OpenSSH, `pam_rssh` / `pam_ssh_agent_auth`, SSSD, Cockpit, and diagnostics.

*Supported platforms: RHEL 9/10, Rocky Linux 9/10, AlmaLinux 9/10, Fedora 40+, Ubuntu 22.04/24.04/26.04 LTS, and Debian 12+.*

---

<a id="install"></a>
## Install

Download RPM, DEB, or tarball packages from [GitHub Releases](https://github.com/CodeFXR/Sentinel/releases):

| Package | Install on | Role |
| --- | --- | --- |
| **`sentinel-dod-pki`** | Servers and workstations | Versioned DoD Root and Intermediate CA certificate bundle (`noarch` / `all`) |
| **`sentinel-core`** | Servers and workstations | Headless `sentinel` CLI for trust, card/PIN tools, SSH, remote `sudo`, SSSD/PAM logon, and `doctor` |
| **`sentinel`** | Workstations *(optional)* | Native desktop app (`sentinel-gui`), app launcher, and icons |

Fedora, RHEL, Rocky, and AlmaLinux:

```bash
sudo dnf install ./sentinel-dod-pki-2026.12.29-1.el9.noarch.rpm \
                 ./sentinel-core-0.1.0~rc.1-1.el9.x86_64.rpm \
                 ./sentinel-0.1.0~rc.1-1.el9.x86_64.rpm
```

Ubuntu and Debian:

```bash
sudo apt install ./sentinel-dod-pki_2026.12.29-1_all.deb \
                 ./sentinel-core_0.1.0~rc.1-1_amd64.deb \
                 ./sentinel_0.1.0~rc.1-1_amd64.deb
```

On headless servers, install only `sentinel-dod-pki` and `sentinel-core`.

---

<a id="quick-start"></a>
## Quick Start

**Workstation:**

```bash
sudo sentinel trust install --sssd-ca-db
sentinel card info
sudo sentinel host configure --mode local --user "$USER" --edipi <10-digit-EDIPI>
sentinel-gui
```

**Headless server:**

```bash
sudo sentinel trust install --sssd-ca-db
sudo sentinel ssh init-server --mode local-keys
sudo sentinel ssh enable-remote-sudo --mode local-keys
sentinel doctor
```

---

<a id="workstation-app"></a>
## Workstation App

Launch **Sentinel** from your application menu (or run `sentinel-gui`) to inspect your card identity, certificates, and recent SSH signing activity. Open **Admin Tools** inside the app to enable the auto-start background agent, route remote servers through Sentinel, configure browser smart card support, or toggle lock-on-removal.

---

> **Disclaimer:** Unofficial open-source software. Not affiliated with, sponsored by, or endorsed by the U.S. Department of Defense (DoD) or the Defense Information Systems Agency (DISA).

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

<p align="center">&copy; 2026 CodeFXR. All rights reserved.</p>
