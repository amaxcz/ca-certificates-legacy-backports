# CA Certificates Legacy Backports

**Trust your elders. Just not their root CAs.**

**Keep your existing Linux system connected to today's internet with up-to-date trusted root certificates — without upgrading `OpenSSL`, `glibc`, or the underlying distribution.**

Legacy Debian (`7–11`), Ubuntu (`12.04–20.04`), and Linux Mint systems ship outdated `ca-certificates` bundles that lack modern root CAs (such as newer Let's Encrypt, Google Trust Services, Sectigo, and DigiCert roots) and still trust expired/distrusted roots. Modern upstream `.deb` packages, however, use `zstd` compression and `openssl (>= 1.1.1)` / `openssl rehash` assumptions that break on older `dpkg` and `openssl 1.0.x`.

**ca-certificates-legacy-backports** automatically tracks Ubuntu 26.04 LTS (`resolute` / `resolute-updates` / `resolute-security`), verifies upstream `Release` GPG signatures and package SHA-256 hashes, and repackages `ca-certificates` into a legacy-compatible `.deb` (`control.tar.gz` + `data.tar.xz`, `openssl (>= 1.0.0)`, and `c_rehash` fallback in `update-ca-certificates`).

**Public Web & APT Repository** *(available over both HTTP and HTTPS; served from this repository's `gh-pages` branch via GitHub Pages + Cloudflare)*:
- **Plain HTTP** *(Debian 7, Ubuntu 12.04, legacy GnuTLS, TLS-filtered networks)*: `http://ca-certificates-legacy-backports.dont-stop-me-now.com/`
- **HTTPS** *(Debian 8+, Ubuntu 14.04+, Linux Mint; requires `apt-transport-https` on Debian ≤ 9 / Ubuntu ≤ 16.04)*: `https://ca-certificates-legacy-backports.dont-stop-me-now.com/`

## Supported Systems (`all`: `amd64`, `i386`, `armhf`, `arm64`)

- **Debian:** 7 (Wheezy), 8 (Jessie), 9 (Stretch), 10 (Buster), 11 (Bullseye)
- **Ubuntu:** 12.04, 14.04, 16.04, 18.04, 20.04

## Quick Start

Signed with an **RSA-4096** GPG key (compatible with `gpgv 1.4` on Debian 7).

### Option 1 — HTTPS with `signed-by` (Debian 9+, Ubuntu 16.04+)

For systems that already have working TLS 1.2+ and `signed-by=` support:

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    curl -fsSL -o "$TEMP_KEYRING" https://ca-certificates-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -d -m 0755 /etc/apt/keyrings && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb [signed-by=/etc/apt/keyrings/dont-stop-me-now-archive-keyring.gpg] https://ca-certificates-legacy-backports.dont-stop-me-now.com legacy main" \
  > /etc/apt/sources.list.d/ca-certificates-legacy-backports.list && \
apt-get update && \
apt-get install ca-certificates
```

### Option 2 — Plain HTTP (Debian 7, Ubuntu 12.04, outdated CA stores)

Works out of the box even when your system's current CA bundle or legacy GnuTLS cannot verify modern HTTPS endpoints yet. Package authenticity is verified by the RSA-4096 GPG signature and pinned SHA-256 key checksum:

```bash
(
  KEY_SHA256="f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02"
  KEY_PATH="/etc/apt/trusted.gpg.d/dont-stop-me-now-archive-keyring.gpg"
  [ -r "$KEY_PATH" ] && echo "$KEY_SHA256  $KEY_PATH" | sha256sum -c - >/dev/null 2>&1 || {
    TEMP_KEYRING=$(mktemp) && \
    wget -qO "$TEMP_KEYRING" http://ca-certificates-legacy-backports.dont-stop-me-now.com/key.gpg && \
    echo "$KEY_SHA256  $TEMP_KEYRING" | sha256sum -c - && \
    install -m 0644 "$TEMP_KEYRING" "$KEY_PATH"
    rc=$?; rm -f "$TEMP_KEYRING"; [ "$rc" -eq 0 ]
  }
) && \
echo "deb http://ca-certificates-legacy-backports.dont-stop-me-now.com legacy main" \
  > /etc/apt/sources.list.d/ca-certificates-legacy-backports.list && \
apt-get update && \
apt-get install ca-certificates
```

Key verification checksums (pinned here over GitHub HTTPS):
- **OpenPGP Fingerprint:** `8DDA A69F DE6C 2B8A 76D1 EEBC 6C97 03C9 87E8 BE47`
- **SHA-256 (`key.gpg`):** `f48f48984ec7baafb4ca0156c9fe9f9b800e7ede809ec72acb6d19d3e33ebd02`
- **SHA-256 (`key.asc`):** `d7f3f0da42ddedc9c8b162523a2f893e838877f5a7d138b191c867c39dee47a5`

> [!NOTE]
> Updating `ca-certificates` fixes root CA trust errors (missing or expired roots), but does not add newer TLS protocol versions (TLS 1.2/1.3) or modern ciphers to older OpenSSL/GnuTLS libraries.

## Verify Your Installation

```bash
apt-cache policy ca-certificates
dpkg -V ca-certificates
openssl version
update-ca-certificates --fresh
grep -c 'BEGIN CERTIFICATE' /etc/ssl/certs/ca-certificates.crt
curl -I https://letsencrypt.org/
curl -I https://www.google.com/
```

## What Can Updated CA Certificates Bring to an Old Linux System?

| Component | Benefits |
| --- | --- |
| **curl & wget** | Restore trust in modern HTTPS endpoints |
| **Git** | Access HTTPS repositories using current trusted roots |
| **APT** | Restore certificate trust for HTTPS package repositories |
| **PHP & web applications** | Restore trust when connecting to external APIs |
| **Python, Perl & Ruby** | Updated CA trust for applications using the system certificate store |
| **System security** | Remove expired and distrusted root CAs from the upstream bundle |
| **Existing infrastructure** | No OpenSSL, `glibc`, or distribution upgrade required |

*(The application must use the system CA store and a TLS library supporting the remote server's protocol and cipher suite.)*

## Automatic Updates (`unattended-upgrades`)

To automatically receive updated root CA bundles via `unattended-upgrades` on Debian 7–11 and Ubuntu 12.04–20.04, create `/etc/apt/apt.conf.d/55unattended-upgrades-ca-certificates-legacy`:

```text
Unattended-Upgrade::Origins-Pattern {
    "origin=ca-certificates-legacy-backports,archive=legacy";
};
```

If you do not already have `/etc/apt/apt.conf.d/60repacked-lts-upgrades`, create it *(if you do not use `repacked-lts-kernels`, you can omit the `Automatic-Reboot` lines — CA certificate updates do not require a reboot)*:

```text
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
// Running kernel stays in memory until reboot; auto-reboot ensures new CVE fixes actually take effect:
Unattended-Upgrade::Automatic-Reboot "true";
// Reboot even while SSH/console sessions are open (Debian 9+ / Ubuntu 16.04+):
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
// Debian 8+ / Ubuntu 14.04+ only (schedule off-peak reboot):
// Unattended-Upgrade::Automatic-Reboot-Time "04:00";
// Prevents conffile prompts and works around Debian 7 (python-apt 0.8.8):
Dpkg::Options {
    "--force-confdef";
    "--force-confold";
};
```

## How It Works

1. **Upstream verification:** `repack.py` queries `resolute`, `resolute-updates`, and `resolute-security` on `archive.ubuntu.com` / `security.ubuntu.com`, verifies `InRelease` / `Release.gpg` against `ubuntu-archive-keyring.gpg` using `gpgv`, and verifies `Packages.gz` and `.deb` SHA-256 checksums.
2. **Legacy `.deb` repacking:** Extracts the upstream `ca-certificates` `.deb` in pure Python, keeps `Package: ca-certificates` (`Architecture: all`) as a drop-in upgrade, relaxes `openssl (>= 1.1.1)` to `openssl (>= 1.0.0)`, patches `usr/sbin/update-ca-certificates` to fall back to `c_rehash` when `openssl rehash` is unavailable (OpenSSL 1.0.x on Debian 7/8 and Ubuntu 12.04/14.04), and writes `control.tar.gz` + `data.tar.xz`.
3. **Signed APT repository:** `apt_repo.py` generates `pool/` and `dists/legacy/main/binary-{all,amd64,i386,armhf,arm64}/`, signs `Release` into `Release.gpg` and `InRelease`, exports `key.gpg` / `key.asc`, and builds the static `index.html` + `releases.json` for `gh-pages`.
4. **Daily automation:** GitHub Actions runs daily at `06:15 UTC` to check for new upstream `ca-certificates` releases and republish only when a newer upstream version is available (or when `force_rebuild` is triggered).

## Local Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

More projects: [dont-stop-me-now.com](https://dont-stop-me-now.com/)
