"""Exercise the release installer using local archives and inert supervisor/privilege fixtures."""

import gzip
import hashlib
import io
import os
from pathlib import Path
import platform
import pty
import select
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest

INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"
BINARY = """#!/bin/sh
case "$1 $2" in
  "version ") echo "omamori ${TEST_REPORTED_VERSION:-9.9.9}" ;;
  "siem --help") [ "$TEST_SIEM_SUPPORTED" = yes ] ;;
  "siem install") echo "$*" >> "$TEST_ACTIONS"; [ "$TEST_MANAGER_AVAILABLE" = yes ] ;;
  *) exit 8 ;;
esac
"""


class Installer(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        fake = root / "commands"
        fake.mkdir()
        commands = {
            "id": 'test "$1" = -u && echo "$TEST_UID"',
            "sudo": """
echo sudo >> "$TEST_ACTIONS"
if [ "$1" = -n ]; then shift; fi
test "$1" = "$OMAMORI_INSTALL_DIR/omamori" || exit 1
exec "$@"
""",
        }
        for name, command in commands.items():
            path = fake / name
            path.write_text("#!/bin/sh\n" + command + "\n")
            path.chmod(0o755)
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
        self.actions = root / "actions"
        self.env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}",
                        OMAMORI_INSTALL_DIR=str(root / "bin"), OMAMORI_BASE_URL=root.as_uri(),
                        OMAMORI_VERSION="v9.9.9", TEST_ACTIONS=str(self.actions),
                        TEST_UID="501", TEST_MANAGER_AVAILABLE="yes", TEST_SIEM_SUPPORTED="yes")
        self.env.pop("OMAMORI_SIEM_SCOPE", None)

    def calls(self):
        return self.actions.read_text().splitlines() if self.actions.exists() else []

    def run_install(self, **settings):
        return subprocess.run(["sh", str(INSTALLER)], env=dict(self.env, **settings),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)

    def test_unattended_setup_requires_a_scope(self):
        for uid, scope in (("501", "user"), ("0", "system")):
            with self.subTest(uid=uid):
                self.actions.unlink(missing_ok=True)
                result = self.run_install(TEST_UID=uid)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("OMAMORI_SIEM_SCOPE", result.stdout)
                self.assertEqual(self.calls(), [])
                result = self.run_install(TEST_UID=uid, OMAMORI_SIEM_SCOPE=scope)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls(), [f"siem install --scope {scope}"])

    def test_offline_manager(self):
        result = self.run_install(TEST_MANAGER_AVAILABLE="no")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        result = self.run_install(TEST_MANAGER_AVAILABLE="no", OMAMORI_SIEM_SCOPE="user")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("native SIEM setup failed", result.stderr)
        self.assertEqual(self.calls(), ["siem install --scope user"])

    def test_bad_checksum_preserves_existing_binary(self):
        installed = Path(self.env["OMAMORI_INSTALL_DIR"]) / "omamori"
        installed.parent.mkdir()
        installed.write_bytes(b"previous installed binary")
        sums = Path(self.temp.name) / "checksums.txt"
        archive = sums.read_text().split()[1]
        sums.write_text("0" * 64 + "  " + archive + "\n")
        result = self.run_install(OMAMORI_SIEM_SCOPE="user")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum", result.stderr)
        self.assertEqual(installed.read_bytes(), b"previous installed binary")
        self.assertEqual(self.calls(), [])

    def test_unexpected_version_stops_before_service_setup(self):
        result = self.run_install(TEST_REPORTED_VERSION="1.0.0", OMAMORI_SIEM_SCOPE="user")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not report version 9.9.9", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_explicit_skip_and_legacy_release(self):
        self.assertEqual(self.run_install(OMAMORI_SIEM_SCOPE="skip").returncode, 0)
        self.assertEqual(self.run_install(TEST_SIEM_SUPPORTED="no").returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertNotEqual(self.run_install(TEST_SIEM_SUPPORTED="no",
                                              OMAMORI_SIEM_SCOPE="system").returncode, 0)

    def test_explicit_elevation(self):
        self.assertEqual(self.run_install(OMAMORI_SIEM_SCOPE="system").returncode, 0)
        self.assertEqual(self.calls(), ["sudo", "siem install --scope system"])

    def test_interactive_default_and_opt_out(self):
        for answer, expected in ((b"\n", ["siem install --scope user"]), (b"n\n", [])):
            with self.subTest(answer=answer):
                self.actions.unlink(missing_ok=True)
                pid, fd = pty.fork()
                if pid == 0:
                    os.execve("/bin/sh", ["sh", str(INSTALLER)], self.env)
                output = b""
                try:
                    deadline = time.monotonic() + 15
                    while b"[Enter] recommended" not in output:
                        if time.monotonic() >= deadline:
                            self.fail("installer did not prompt for native setup")
                        if select.select([fd], [], [], 0.2)[0]:
                            output += os.read(fd, 4096)
                    os.write(fd, answer)
                    while True:
                        if select.select([fd], [], [], 0.05)[0]:
                            try:
                                output += os.read(fd, 4096)
                            except OSError:
                                pass  # Linux returns EIO when the slave closes.
                        completed, status = os.waitpid(pid, os.WNOHANG)
                        if completed:
                            pid = None
                            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                            break
                        if time.monotonic() >= deadline:
                            self.fail(f"interactive installer did not finish: {output!r}")
                        time.sleep(0.02)
                finally:
                    os.close(fd)
                    if pid:
                        os.kill(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)
                self.assertEqual(self.calls(), expected)


if __name__ == "__main__":
    unittest.main()
