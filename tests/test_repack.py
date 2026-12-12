"""Unit tests for ca-certificates-legacy-backports."""

from __future__ import annotations

import datetime
import gzip
import hashlib
import io
import json
import lzma
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import apt_repo
import deb_utils
import repack


def _build_synthetic_tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith("update-ca-certificates") or name in ("./postinst",) else 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _build_synthetic_deb(control_files: dict[str, bytes], data_files: dict[str, bytes]) -> bytes:
    ctrl_xz = lzma.compress(_build_synthetic_tar(control_files))
    data_xz = lzma.compress(_build_synthetic_tar(data_files))
    buf = io.BytesIO()
    buf.write(deb_utils.AR_MAGIC)
    for name, payload in (
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", ctrl_xz),
        ("data.tar.xz", data_xz),
    ):
        buf.write(deb_utils.format_ar_header(name, len(payload)))
        buf.write(payload)
        if len(payload) % 2 == 1:
            buf.write(b"\n")
    return buf.getvalue()


class TestDebUtilsAndRepack(unittest.TestCase):
    def test_load_repo_config(self) -> None:
        cfg = deb_utils.load_config(pathlib.Path("config.toml"))
        self.assertEqual(cfg.package.name, "ca-certificates")
        self.assertEqual(cfg.apt.suite, "legacy")
        self.assertIn("resolute-security", cfg.upstream.suites)
        self.assertIn("amd64", cfg.apt.architectures)

    def test_deb_version_comparison(self) -> None:
        self.assertTrue(deb_utils.deb_version_gt("20240203", "20210119"))
        self.assertTrue(deb_utils.deb_version_gt("20240203+amaxcz.20261202.1200", "20240203"))
        self.assertTrue(
            deb_utils.deb_version_gt(
                "20240203+amaxcz.20261202.1201",
                "20240203+amaxcz.20261202.1200",
            )
        )
        self.assertEqual(deb_utils.compare_deb_versions("1:2.0-1", "1:2.0-1"), 0)
        self.assertTrue(deb_utils.deb_version_gt("1:1.0", "20240203"))

    def test_relax_depends_and_patch_script(self) -> None:
        relaxed = repack.relax_depends_for_legacy(
            "openssl (>= 1.1.1), debconf (>= 0.5) | debconf-2.0"
        )
        self.assertEqual(relaxed, "openssl (>= 1.0.0), debconf (>= 0.5) | debconf-2.0")

        orig_script = (
            b"#!/bin/sh\nset -e\n"
            b"openssl rehash /etc/ssl/certs\n"
        )
        patched = repack.patch_update_ca_certificates(orig_script)
        text = patched.decode("utf-8")
        self.assertIn("c_rehash", text)
        self.assertIn("_rehash_certs /etc/ssl/certs", text)
        # Ensure the helper itself still calls `openssl rehash` (no infinite recursion)
        self.assertIn('openssl rehash "$@"', text)
        # Idempotent
        self.assertEqual(repack.patch_update_ca_certificates(patched), patched)

        # Functional test: actually execute the patched script with mock openssl & c_rehash
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            script_path = tmp_path / "update-ca-certificates"
            script_path.write_bytes(patched)
            script_path.chmod(0o755)

            # Case 1: Modern OpenSSL supporting `openssl rehash`
            modern_bin = tmp_path / "modern_bin"
            modern_bin.mkdir()
            (modern_bin / "openssl").write_text(
                '#!/bin/sh\nif [ "$1" = "rehash" ] && [ "$2" = "-h" ]; then echo "Usage: rehash [options]"; exit 0; fi\necho "openssl:$*" >> "$TEST_LOG"\nexit 0\n',
                encoding="utf-8",
            )
            (modern_bin / "openssl").chmod(0o755)
            modern_log = tmp_path / "modern.log"
            env = dict(os.environ, PATH=f"{modern_bin}:/bin:/usr/bin", TEST_LOG=str(modern_log))
            subprocess.run(["/bin/sh", str(script_path)], env=env, check=True)
            self.assertIn("openssl:rehash /etc/ssl/certs", modern_log.read_text(encoding="utf-8"))

            # Case 2: Legacy OpenSSL 1.0.x (prints Error even with exit 0) -> falls back to `c_rehash`
            legacy_bin = tmp_path / "legacy_bin"
            legacy_bin.mkdir()
            (legacy_bin / "openssl").write_text(
                '#!/bin/sh\necho "openssl:Error: \'rehash\' is an invalid command." >&2\nexit 0\n',
                encoding="utf-8",
            )
            (legacy_bin / "openssl").chmod(0o755)
            (legacy_bin / "c_rehash").write_text(
                '#!/bin/sh\necho "c_rehash:$*" >> "$TEST_LOG"\nexit 0\n',
                encoding="utf-8",
            )
            (legacy_bin / "c_rehash").chmod(0o755)
            legacy_log = tmp_path / "legacy.log"
            env = dict(os.environ, PATH=f"{legacy_bin}:/bin:/usr/bin", TEST_LOG=str(legacy_log))
            subprocess.run(["/bin/sh", str(script_path)], env=env, check=True)
            self.assertIn("c_rehash:/etc/ssl/certs", legacy_log.read_text(encoding="utf-8"))

    def test_end_to_end_repack_and_apt_repo(self) -> None:
        cfg = deb_utils.load_config(pathlib.Path("config.toml"))
        upstream_deb = _build_synthetic_deb(
            control_files={
                "./control": (
                    b"Package: ca-certificates\n"
                    b"Version: 20240203\n"
                    b"Architecture: all\n"
                    b"Maintainer: Ubuntu Developers <ubuntu@example.com>\n"
                    b"Depends: openssl (>= 1.1.1), debconf (>= 0.5) | debconf-2.0\n"
                    b"Section: misc\n"
                    b"Priority: important\n"
                    b"Description: Common CA certificates\n"
                ),
                "./postinst": b"#!/bin/sh\nset -e\nexit 0\n",
                "./md5sums": (
                    b"00000000000000000000000000000000  usr/sbin/update-ca-certificates\n"
                    b"11111111111111111111111111111111  usr/share/ca-certificates/mozilla/Example.crt\n"
                ),
            },
            data_files={
                "./usr/sbin/update-ca-certificates": (
                    b"#!/bin/sh\nset -e\nopenssl rehash /etc/ssl/certs\n"
                ),
                "./usr/share/ca-certificates/mozilla/Example.crt": b"CERT\n",
            },
        )

        fixed_now = datetime.datetime(2026, 12, 2, 12, 0, tzinfo=datetime.timezone.utc)
        ctrl_gz, data_xz, new_ver, up_ver = repack.repack_deb_bytes(
            upstream_deb, cfg, now_utc=fixed_now
        )
        self.assertEqual(up_ver, "20240203")
        self.assertEqual(new_ver, "20240203+amaxcz.20261202.1200")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            in_dir = tmp_path / "dist"
            out_dir = tmp_path / "repo"
            deb_path = in_dir / f"ca-certificates_{new_ver}_all.deb"
            deb_utils.write_deb_archive(deb_path, ctrl_gz, data_xz)

            ctrl = deb_utils.read_deb_control(deb_path)
            self.assertEqual(ctrl["Package"], "ca-certificates")
            self.assertEqual(ctrl["Version"], new_ver)
            self.assertEqual(
                ctrl["Depends"],
                "openssl (>= 1.0.0), debconf (>= 0.5) | debconf-2.0",
            )

            # Verify patched script inside data.tar.xz
            members = dict(deb_utils.iter_ar_members(deb_path.read_bytes()))
            self.assertIn("control.tar.gz", members)
            self.assertIn("data.tar.xz", members)
            raw_data = deb_utils.decompress_tar_payload("data.tar.xz", members["data.tar.xz"])
            self.assertNotIn(b"PaxHeader", raw_data)
            with tarfile.open(fileobj=io.BytesIO(raw_data), mode="r:") as tf:
                for m in tf.getmembers():
                    self.assertEqual(m.pax_headers, {})
                script_bytes = tf.extractfile("./usr/sbin/update-ca-certificates").read()
                self.assertIn("c_rehash", script_bytes.decode("utf-8"))

            raw_ctrl = deb_utils.decompress_tar_payload("control.tar.gz", members["control.tar.gz"])
            self.assertNotIn(b"PaxHeader", raw_ctrl)
            with tarfile.open(fileobj=io.BytesIO(raw_ctrl), mode="r:") as tf:
                for m in tf.getmembers():
                    self.assertEqual(m.pax_headers, {})
                md5sums_text = tf.extractfile("./md5sums").read().decode("utf-8")
                expected_md5 = hashlib.md5(script_bytes).hexdigest()
                self.assertIn(f"{expected_md5}  usr/sbin/update-ca-certificates", md5sums_text)

            apt_repo.build_apt_repo(cfg, [in_dir], out_dir)
            self.assertTrue((out_dir / "dists" / "legacy" / "Release").is_file())
            self.assertTrue((out_dir / "index.html").is_file())
            self.assertTrue((out_dir / "favicon.svg").is_file())
            self.assertTrue((out_dir / "llms.txt").is_file())
            self.assertTrue((out_dir / "robots.txt").is_file())
            robots_text = (out_dir / "robots.txt").read_text(encoding="utf-8")
            self.assertIn("Content-Signal: ai-train=yes, search=yes, ai-input=yes", robots_text)
            self.assertTrue((out_dir / "sitemap.xml").is_file())
            self.assertTrue((out_dir / "releases.json").is_file())

            index_html = (out_dir / "index.html").read_text(encoding="utf-8")
            self.assertIn("Trust your elders. Just not their root CAs.", index_html)
            self.assertIn("dont-stop-me-now-archive-keyring.gpg", index_html)
            self.assertIn("More projects:", index_html)
            self.assertIn("Option 1 — HTTPS", index_html)
            self.assertIn("Option 2 — Plain HTTP", index_html)
            self.assertIn('property="og:title"', index_html)

            amd64_pkg_gz = out_dir / "dists" / "legacy" / "main" / "binary-amd64" / "Packages.gz"
            self.assertTrue(amd64_pkg_gz.is_file())
            pkg_text = gzip.decompress(amd64_pkg_gz.read_bytes()).decode("utf-8")
            self.assertIn(f"Version: {new_ver}", pkg_text)

            releases = json.loads((out_dir / "releases.json").read_text(encoding="utf-8"))
            self.assertEqual(releases["packages"][0]["version"], new_ver)
            self.assertEqual(releases["generator"]["deb_utils"], deb_utils.__version__)
            self.assertEqual(releases["generator"]["apt_repo"], apt_repo.__version__)
            self.assertTrue(repack.__version__)

    def test_version_constants_cli_and_releases_generator(self) -> None:
        pattern = re.compile(r"^\d{4}\.\d{2}\.\d{2}\.\d{4}$")
        for mod in (deb_utils, repack, apt_repo):
            self.assertRegex(mod.__version__, pattern)

        for script in ("repack.py", "apt_repo.py"):
            proc = subprocess.run(
                [sys.executable, script, "--version"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn(deb_utils.__version__, proc.stdout)

    def test_find_latest_upstream_retries_on_mirror_race(self) -> None:
        cfg = deb_utils.load_config(pathlib.Path("config.toml"))
        stale_gz = gzip.compress(b"Package: ca-certificates\nVersion: 20240101\n")
        fresh_gz = gzip.compress(
            b"Package: ca-certificates\nVersion: 20261130ubuntu0.26.04.1\n"
            b"Filename: pool/main/c/ca-certificates/ca-certificates_all.deb\n"
            b"SHA256: " + b"a" * 64 + b"\nSize: 1234\n"
        )
        fresh_hash = deb_utils.sha256_bytes(fresh_gz)
        index_rel = "main/binary-amd64/Packages.gz"

        # 1st attempt returns stale Packages.gz (mismatch), 2nd attempt succeeds.
        with mock.patch(
            "repack.verify_release_signature",
            return_value=("", {index_rel: (fresh_hash, len(fresh_gz))}),
        ), mock.patch(
            "repack.download_bytes",
            side_effect=[stale_gz, fresh_gz, fresh_gz, fresh_gz],
        ):
            cand = repack.find_latest_upstream(cfg, "off", retry_delay=0.0)
            self.assertEqual(cand.version, "20261130ubuntu0.26.04.1")


if __name__ == "__main__":
    unittest.main()
