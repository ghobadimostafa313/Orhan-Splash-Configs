import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENSURE_NPM = ROOT / "scripts" / "ensure-npm.sh"


class EnsureNpmTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.temp_path = Path(self.temp.name)
        self.bin_dir = self.temp_path / "bin"
        self.bin_dir.mkdir()
        self.version_file = self.temp_path / "npm-version"
        self.log_file = self.temp_path / "npm-args"
        self.version_file.write_text("9.2.0\n", encoding="utf-8")
        fake_npm = self.bin_dir / "npm"
        fake_npm.write_text(
            """#!/usr/bin/env bash
set -eu
printf '%s\\n' "$*" >> "$NPM_LOG"
if [[ "$1" == "--version" ]]; then
    cat "$NPM_VERSION_FILE"
elif [[ "$1" == "install" ]]; then
    [[ "${NPM_INSTALL_FAIL:-0}" != 1 ]] || exit 1
    if [[ -n "${NPM_NEXT_VERSION:-}" ]]; then
        printf '%s\\n' "$NPM_NEXT_VERSION" > "$NPM_VERSION_FILE"
    fi
else
    exit 2
fi
""",
            encoding="utf-8",
        )
        fake_npm.chmod(0o755)
        self.env = os.environ.copy()
        self.env["PATH"] = str(self.bin_dir) + os.pathsep + self.env.get("PATH", "")
        self.env["NPM_VERSION_FILE"] = str(self.version_file)
        self.env["NPM_LOG"] = str(self.log_file)
        self.env.pop("NPM_NEXT_VERSION", None)
        self.env.pop("NPM_INSTALL_FAIL", None)
        self.bash = shutil.which("bash")
        if self.bash is None:
            self.skipTest("bash is required for the npm bootstrap tests")

    def run_helper(self, *args):
        return subprocess.run(
            [self.bash, str(ENSURE_NPM), *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    def logged_args(self):
        if not self.log_file.exists():
            return []
        return self.log_file.read_text(encoding="utf-8").splitlines()

    def test_upgrades_npm_9_and_verifies_npm_10(self):
        self.env["NPM_NEXT_VERSION"] = "10.8.2"

        result = self.run_helper()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("npm 10.8.2 is ready.", result.stdout)
        self.assertIn(
            "install --global --prefix /usr/local --no-audit --no-fund npm@10",
            self.logged_args(),
        )
        self.assertEqual(self.version_file.read_text(encoding="utf-8").strip(), "10.8.2")

    def test_fails_if_npm_install_does_not_upgrade_version(self):
        result = self.run_helper()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("npm 10 or newer is required", result.stderr)
        self.assertIn(
            "install --global --prefix /usr/local --no-audit --no-fund npm@10",
            self.logged_args(),
        )

    def test_check_mode_rejects_old_npm_without_installing(self):
        result = self.run_helper("--check")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("npm 10 or newer is required", result.stderr)
        self.assertNotIn("install", self.logged_args())

    def test_current_npm_10_does_not_trigger_upgrade(self):
        self.version_file.write_text("10.4.1\n", encoding="utf-8")

        result = self.run_helper()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("npm 10.4.1 is ready.", result.stdout)
        self.assertNotIn("install", self.logged_args())

    def test_fails_when_npm_upgrade_command_fails(self):
        self.env["NPM_INSTALL_FAIL"] = "1"

        result = self.run_helper()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not install the required npm version", result.stderr)


if __name__ == "__main__":
    unittest.main()
