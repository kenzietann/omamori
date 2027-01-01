"""Exercise the release installer using local archives."""

import gzip
import hashlib
import io
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest

INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"
BINARY = """#!/bin/sh
case "$1 $2" in
  "version ") echo "omamori ${TEST_REPORTED_VERSION:-9.9.9}" ;;
  *) exit 8 ;;
esac
"""


class Installer(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        system = platform.system().lower()
        arch = "arm64" if platform.machine() in ("aarch64", "arm64") else "amd64"
        name = f"omamori_9.9.9_{system}_{arch}"
        archive = root / (name + ".tar.gz")
        with gzip.open(archive, "wb") as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as tar:
                info = tarfile.TarInfo(name + "/omamori")
                info.mode, info.size = 0o755, len(BINARY)
                tar.addfile(info, io.BytesIO(BINARY.encode()))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (root / "checksums.txt").write_text(f"{digest}  {archive.name}\n")
        self.env = dict(os.environ, OMAMORI_INSTALL_DIR=str(root / "bin"), OMAMORI_BASE_URL=root.as_uri(),
                        OMAMORI_VERSION="v9.9.9")

    def run_install(self, **settings):
        return subprocess.run(["sh", str(INSTALLER)], env=dict(self.env, **settings),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)

    def test_install(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("omamori demo", result.stdout)
        self.assertTrue(os.access(Path(self.env["OMAMORI_INSTALL_DIR"]) / "omamori", os.X_OK))

    def test_bad_checksum_preserves_existing_binary(self):
        installed = Path(self.env["OMAMORI_INSTALL_DIR"]) / "omamori"
        installed.parent.mkdir()
        installed.write_bytes(b"previous installed binary")
        sums = Path(self.temp.name) / "checksums.txt"
        archive = sums.read_text().split()[1]
        sums.write_text("0" * 64 + "  " + archive + "\n")
        result = self.run_install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum", result.stderr)
        self.assertEqual(installed.read_bytes(), b"previous installed binary")

    def test_unexpected_version_is_an_error(self):
        result = self.run_install(TEST_REPORTED_VERSION="1.0.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not report version 9.9.9", result.stderr)


if __name__ == "__main__":
    unittest.main()
