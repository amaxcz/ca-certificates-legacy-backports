#!/usr/bin/env python3
"""Download and repackage upstream Ubuntu ``ca-certificates`` for legacy Debian/Ubuntu.

Pure Python implementation: verifies upstream Release GPG signatures and package
SHA-256 checksums, relaxes ``openssl`` version constraints for OpenSSL 1.0.x,
adds a ``c_rehash`` fallback to ``update-ca-certificates`` when ``openssl rehash``
is unavailable, and writes ``control.tar.gz`` + ``data.tar.xz`` compatible with
``dpkg >= 1.16`` (Debian 7+ / Ubuntu 12.04+).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import gzip
import hashlib
import io
import logging
import lzma
import pathlib
import re
import sys
import tarfile
import time
from typing import Optional

import deb_utils
from deb_utils import (
    RepoConfig,
    RepackError,
    deb_version_gt,
    decompress_tar_payload,
    download_bytes,
    iter_ar_members,
    load_config,
    parse_packages_index,
    sha256_bytes,
    verify_release_signature,
    write_deb_archive,
)

__version__ = "2026.12.02.1314"
LOG = logging.getLogger("repack")

_OPENSSL_DEP_RE = re.compile(r"\bopenssl\s*\([^)]*\)")


@dataclasses.dataclass(frozen=True)
class UpstreamCandidate:
    """Resolved upstream ``ca-certificates`` package candidate."""

    suite: str
    mirror: str
    version: str
    filename: str
    sha256: str
    size: int


def _suite_mirror(cfg: RepoConfig, suite: str) -> str:
    if suite.endswith("-security"):
        return cfg.upstream.security_mirror
    return cfg.upstream.mirror


def _fetch_suite_packages(
    cfg: RepoConfig,
    suite_url: str,
    index_rel: str,
    sig_mode: str,
    *,
    attempts: int = 2,
    retry_delay: float = 10.0,
) -> str:
    """Fetch ``InRelease`` and ``Packages.gz``, retrying on transient mirror sync races."""
    for attempt in range(1, attempts + 1):
        _, release_hashes = verify_release_signature(
            suite_url,
            pathlib.Path(cfg.security.ubuntu_keyring),
            sig_mode,
        )
        if index_rel not in release_hashes:
            raise RepackError(f"{index_rel} missing from {suite_url}/Release")
        expected_sha256, _ = release_hashes[index_rel]

        gz_bytes = download_bytes(f"{suite_url}/{index_rel}")
        actual_sha256 = sha256_bytes(gz_bytes)
        if actual_sha256 == expected_sha256:
            return gzip.decompress(gz_bytes).decode("utf-8", errors="replace")

        if attempt < attempts:
            LOG.warning(
                "Mirror sync race for %s/%s (expected %s, got %s); retrying in %.0fs (%d/%d)...",
                suite_url,
                index_rel,
                expected_sha256[:12],
                actual_sha256[:12],
                retry_delay,
                attempt,
                attempts,
            )
            time.sleep(retry_delay)
            continue

        raise RepackError(
            f"SHA-256 mismatch for {suite_url}/{index_rel}: "
            f"expected {expected_sha256}, got {actual_sha256}"
        )
    raise RepackError(f"Failed to fetch {suite_url}/{index_rel}")


def find_latest_upstream(
    cfg: RepoConfig,
    sig_mode: str,
    *,
    retry_delay: float = 10.0,
) -> UpstreamCandidate:
    """Query configured Ubuntu pockets and return the newest ``ca-certificates``."""
    best: Optional[UpstreamCandidate] = None
    index_rel = f"{cfg.upstream.component}/binary-{cfg.upstream.arch}/Packages.gz"

    for suite in cfg.upstream.suites:
        mirror = _suite_mirror(cfg, suite)
        suite_url = f"{mirror}/dists/{suite}"
        LOG.info("Checking upstream suite %s (%s)", suite, suite_url)
        packages_text = _fetch_suite_packages(
            cfg, suite_url, index_rel, sig_mode, retry_delay=retry_delay
        )
        for stanza in parse_packages_index(packages_text):
            if stanza.get("Package") != cfg.upstream.package:
                continue
            ver = stanza.get("Version", "")
            filename = stanza.get("Filename", "")
            pkg_sha256 = stanza.get("SHA256", "").lower()
            pkg_size = int(stanza.get("Size", "0") or "0")
            if not ver or not filename or not pkg_sha256:
                continue
            cand = UpstreamCandidate(
                suite=suite,
                mirror=mirror,
                version=ver,
                filename=filename,
                sha256=pkg_sha256,
                size=pkg_size,
            )
            if best is None or deb_version_gt(cand.version, best.version):
                best = cand

    if best is None:
        raise RepackError(
            f"Package {cfg.upstream.package!r} not found in suites {cfg.upstream.suites}"
        )
    return best


def live_apt_has_upstream_version(
    apt_packages_gz_url: str, package_name: str, upstream_version: str
) -> bool:
    """Return True if the live APT repo already serves this upstream version or newer."""
    try:
        gz_bytes = download_bytes(apt_packages_gz_url, retries=2, timeout=15)
    except RepackError as exc:
        LOG.info("Live APT index unavailable (%s); proceeding with build.", exc)
        return False

    text = gzip.decompress(gz_bytes).decode("utf-8", errors="replace")
    for stanza in parse_packages_index(text):
        if stanza.get("Package") != package_name:
            continue
        live_ver = stanza.get("Version", "")
        base_live_ver = live_ver.split("+", 1)[0]
        if base_live_ver == upstream_version or deb_version_gt(
            base_live_ver, upstream_version
        ):
            LOG.info(
                "Live APT already has %s %s (covers upstream %s).",
                package_name,
                live_ver,
                upstream_version,
            )
            return True
    return False


def build_repacked_version(
    upstream_version: str,
    version_suffix: str,
    append_timestamp: bool,
    now_utc: Optional[datetime.datetime] = None,
) -> str:
    """Construct a strictly-newer Debian version string for the repacked package."""
    ver = f"{upstream_version}+{version_suffix}"
    if append_timestamp:
        ts = (now_utc or datetime.datetime.now(datetime.timezone.utc)).strftime(
            "%Y%m%d.%H%M"
        )
        ver = f"{ver}.{ts}"
    return ver


def relax_depends_for_legacy(depends_value: str) -> str:
    """Relax ``openssl (>= 1.1.1)`` to ``openssl (>= 1.0.0)`` for legacy OpenSSL."""
    return _OPENSSL_DEP_RE.sub("openssl (>= 1.0.0)", depends_value)


def rewrite_control_text(
    control_text: str,
    *,
    package_name: str,
    new_version: str,
    maintainer: str,
    section: str,
    priority: str,
) -> str:
    """Update ``DEBIAN/control`` fields for legacy compatibility."""
    lines: list[str] = []
    for line in control_text.splitlines():
        if line.startswith("Package:"):
            lines.append(f"Package: {package_name}")
        elif line.startswith("Version:"):
            lines.append(f"Version: {new_version}")
        elif line.startswith("Maintainer:"):
            lines.append(f"Maintainer: {maintainer}")
        elif line.startswith("Section:"):
            lines.append(f"Section: {section}")
        elif line.startswith("Priority:"):
            lines.append(f"Priority: {priority}")
        elif line.startswith("Depends:"):
            dep_val = line.split(":", 1)[1].strip()
            lines.append(f"Depends: {relax_depends_for_legacy(dep_val)}")
        else:
            lines.append(line)
    return "\n".join(lines).rstrip("\n") + "\n"


def patch_update_ca_certificates(script_bytes: bytes) -> bytes:
    """Add ``c_rehash`` fallback when ``openssl rehash`` is unsupported (OpenSSL 1.0.x).

    Idempotent: if the script already contains the fallback marker or does not
    invoke ``openssl rehash``, it is returned unchanged.
    """
    text = script_bytes.decode("utf-8", errors="surrogateescape")
    marker = "# legacy-backports: c_rehash fallback for OpenSSL < 1.1.0"
    if marker in text:
        return script_bytes
    if "openssl rehash" not in text:
        return script_bytes

    helper = (
        f"\n{marker}\n"
        "_rehash_certs() {\n"
        "  if openssl rehash -h 2>&1 | grep -qi '^Usage:'; then\n"
        '    openssl rehash "$@"\n'
        "  elif command -v c_rehash >/dev/null 2>&1; then\n"
        '    [ "${1:-}" = "-v" ] && shift\n'
        '    c_rehash "$@"\n'
        "  else\n"
        '    echo "E: neither openssl rehash nor c_rehash is available" >&2\n'
        "    return 1\n"
        "  fi\n"
        "}\n"
    )

    # Replace original invocations BEFORE inserting the helper so the helper's
    # own `openssl rehash` check is not rewritten into infinite recursion.
    patched = re.sub(r"\bopenssl\s+rehash\b", "_rehash_certs", text)

    lines = patched.splitlines(keepends=True)
    insert_idx = 0
    for idx, line in enumerate(lines[:15]):
        if line.startswith("#!") or line.startswith("set "):
            insert_idx = idx + 1
    lines.insert(insert_idx, helper)
    return "".join(lines).encode("utf-8", errors="surrogateescape")


def update_md5sums(md5sums_bytes: bytes, updated_hashes: dict[str, str]) -> bytes:
    """Update MD5 entries in ``DEBIAN/md5sums`` for modified files."""
    if not updated_hashes:
        return md5sums_bytes
    lines = md5sums_bytes.decode("utf-8", errors="replace").splitlines()
    out_lines: list[str] = []
    seen: set[str] = set()
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) == 2:
            rel_path = parts[1].lstrip("./")
            if rel_path in updated_hashes:
                out_lines.append(f"{updated_hashes[rel_path]}  {parts[1]}")
                seen.add(rel_path)
                continue
        out_lines.append(line)
    for rel_path, digest in updated_hashes.items():
        if rel_path not in seen:
            out_lines.append(f"{digest}  {rel_path}")
    return ("\n".join(out_lines) + "\n").encode("utf-8")


def repack_deb_bytes(
    upstream_deb: bytes,
    cfg: RepoConfig,
    now_utc: Optional[datetime.datetime] = None,
) -> tuple[bytes, bytes, str, str]:
    """Repackage an upstream ``.deb`` into ``(control_tar_gz, data_tar_xz, new_ver, upstream_ver)``."""
    control_member: Optional[tuple[str, bytes]] = None
    data_member: Optional[tuple[str, bytes]] = None

    for name, payload in iter_ar_members(upstream_deb):
        if name.startswith("control.tar"):
            control_member = (name, payload)
        elif name.startswith("data.tar"):
            data_member = (name, payload)

    if control_member is None or data_member is None:
        raise RepackError("Upstream .deb is missing control.tar or data.tar")

    raw_control_tar = decompress_tar_payload(*control_member)
    raw_data_tar = decompress_tar_payload(*data_member)

    upstream_ver: Optional[str] = None
    new_ver: Optional[str] = None
    modified_md5s: dict[str, str] = {}

    # Rebuild data.tar.xz first so we can update DEBIAN/md5sums accurately.
    # Use tarfile.GNU_FORMAT so legacy dpkg (e.g. dpkg 1.16 on Debian 7) never
    # sees PAX extended headers ("corrupted filesystem tarfile").
    data_xz_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(raw_data_tar), mode="r:") as src_tf:
        with lzma.open(
            data_xz_buf, mode="wb", preset=cfg.package.xz_preset
        ) as xz_fh:
            with tarfile.open(
                fileobj=xz_fh, mode="w:", format=tarfile.GNU_FORMAT
            ) as dst_tf:
                for member in src_tf.getmembers():
                    clean = member.name.lstrip("./")
                    fileobj = src_tf.extractfile(member) if member.isfile() else None
                    if clean == "usr/sbin/update-ca-certificates" and fileobj is not None:
                        patched = patch_update_ca_certificates(fileobj.read())
                        modified_md5s[clean] = hashlib.md5(patched).hexdigest()
                        info = tarfile.TarInfo(name=member.name)
                        info.size = len(patched)
                        info.mode = member.mode
                        info.mtime = member.mtime
                        info.uid = member.uid
                        info.gid = member.gid
                        info.uname = member.uname
                        info.gname = member.gname
                        dst_tf.addfile(info, io.BytesIO(patched))
                    else:
                        dst_tf.addfile(member, fileobj)

    # Rebuild control.tar.gz (GNU_FORMAT for dpkg 1.16 compatibility)
    control_gz_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(raw_control_tar), mode="r:") as src_tf:
        with gzip.GzipFile(fileobj=control_gz_buf, mode="wb", mtime=0) as gz_fh:
            with tarfile.open(
                fileobj=gz_fh, mode="w:", format=tarfile.GNU_FORMAT
            ) as dst_tf:
                for member in src_tf.getmembers():
                    clean = member.name.lstrip("./")
                    fileobj = src_tf.extractfile(member) if member.isfile() else None
                    if clean == "control" and fileobj is not None:
                        orig_text = fileobj.read().decode("utf-8", errors="replace")
                        m_ver = re.search(r"^Version:\s*(\S+)", orig_text, re.M)
                        if not m_ver:
                            raise RepackError("Upstream control missing Version")
                        upstream_ver = m_ver.group(1)
                        new_ver = build_repacked_version(
                            upstream_ver,
                            cfg.package.version_suffix,
                            cfg.package.append_timestamp,
                            now_utc=now_utc,
                        )
                        new_text = rewrite_control_text(
                            orig_text,
                            package_name=cfg.package.name,
                            new_version=new_ver,
                            maintainer=cfg.package.maintainer,
                            section=cfg.package.section,
                            priority=cfg.package.priority,
                        )
                        new_bytes = new_text.encode("utf-8")
                        info = tarfile.TarInfo(name=member.name)
                        info.size = len(new_bytes)
                        info.mode = member.mode
                        info.mtime = member.mtime
                        info.uid = 0
                        info.gid = 0
                        info.uname = "root"
                        info.gname = "root"
                        dst_tf.addfile(info, io.BytesIO(new_bytes))
                    elif clean == "md5sums" and fileobj is not None and modified_md5s:
                        new_md5sums = update_md5sums(fileobj.read(), modified_md5s)
                        info = tarfile.TarInfo(name=member.name)
                        info.size = len(new_md5sums)
                        info.mode = member.mode
                        info.mtime = member.mtime
                        info.uid = 0
                        info.gid = 0
                        info.uname = "root"
                        info.gname = "root"
                        dst_tf.addfile(info, io.BytesIO(new_md5sums))
                    else:
                        dst_tf.addfile(member, fileobj)

    if upstream_ver is None or new_ver is None:
        raise RepackError("No control file found in upstream control.tar")

    return control_gz_buf.getvalue(), data_xz_buf.getvalue(), new_ver, upstream_ver


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=pathlib.Path, default=pathlib.Path("config.toml"))
    parser.add_argument("--output-dir", type=pathlib.Path, default=pathlib.Path("dist"))
    parser.add_argument(
        "--verify-upstream-sig",
        choices=("auto", "require", "off"),
        default=None,
    )
    parser.add_argument("--check-apt-url", default=None)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} (deb_utils {deb_utils.__version__})",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    cfg = load_config(args.config)
    sig_mode = args.verify_upstream_sig or cfg.security.verify_upstream_sig

    cand = find_latest_upstream(cfg, sig_mode)
    LOG.info(
        "Latest upstream %s: %s (from %s)",
        cfg.upstream.package,
        cand.version,
        cand.suite,
    )

    if args.check_apt_url and not args.force:
        if live_apt_has_upstream_version(
            args.check_apt_url, cfg.package.name, cand.version
        ):
            LOG.info("Skipping build; live APT is already up to date.")
            return 0

    deb_url = f"{cand.mirror}/{cand.filename}"
    LOG.info("Downloading %s", deb_url)
    upstream_deb = download_bytes(deb_url)
    actual_sha = sha256_bytes(upstream_deb)
    if actual_sha != cand.sha256:
        raise RepackError(
            f"SHA-256 mismatch for {deb_url}: expected {cand.sha256}, got {actual_sha}"
        )

    control_gz, data_xz, new_ver, _ = repack_deb_bytes(upstream_deb, cfg)
    out_name = f"{cfg.package.name}_{new_ver}_all.deb"
    out_path = args.output_dir / out_name
    write_deb_archive(out_path, control_gz, data_xz, data_member_name="data.tar.xz")
    LOG.info("Built %s", out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
