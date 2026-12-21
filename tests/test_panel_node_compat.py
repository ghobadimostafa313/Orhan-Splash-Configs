import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PACKAGE_PATCHER = ROOT / "scripts" / "patch-panel-api-build.py"
TYPESCRIPT_LOADER = ROOT / "scripts" / "compat-typescript-loader.mjs"
EXPECTED_SCRIPT = (
    "node --experimental-strip-types --disable-warning=ExperimentalWarning "
    "scripts/build-openapi.mjs"
)
COMPAT_SCRIPT = (
    "node --experimental-loader ./scripts/compat-typescript-loader.mjs "
    "--disable-warning=ExperimentalWarning scripts/build-openapi.mjs"
)


class PanelNodeCompatTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.temp_path = Path(self.temp.name)

    def run_patcher(self, package_path):
        return subprocess.run(
            [sys.executable, str(PACKAGE_PATCHER), str(package_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    def test_patch_updates_only_the_pinned_api_generation_command(self):
        package_path = self.temp_path / "package.json"
        package_path.write_text(
            json.dumps(
                {
                    "scripts": {
                        "gen:api": EXPECTED_SCRIPT,
                        "build": "npm run gen:api && vite build",
                    },
                    "version": "0.4.1",
                }
            ),
            encoding="utf-8",
        )

        result = self.run_patcher(package_path)

        self.assertEqual(result.returncode, 0, result.stderr)
        package = json.loads(package_path.read_text(encoding="utf-8"))
        self.assertEqual(package["scripts"]["gen:api"], COMPAT_SCRIPT)
        self.assertEqual(package["scripts"]["build"], "npm run gen:api && vite build")
        self.assertEqual(package["version"], "0.4.1")

    def test_patch_refuses_an_unrecognized_upstream_command(self):
        package_path = self.temp_path / "package.json"
        original = {"scripts": {"gen:api": "node scripts/other.mjs"}}
        package_path.write_text(json.dumps(original), encoding="utf-8")

        result = self.run_patcher(package_path)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("command has changed", result.stderr)
        self.assertEqual(json.loads(package_path.read_text(encoding="utf-8")), original)

    def test_loader_executes_typescript_imports_without_native_strip_support(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is required for the loader integration test")

        frontend = self.temp_path / "frontend"
        scripts = frontend / "scripts"
        typescript = frontend / "node_modules" / "typescript"
        source = frontend / "src"
        scripts.mkdir(parents=True)
        typescript.mkdir(parents=True)
        source.mkdir(parents=True)
        shutil.copyfile(TYPESCRIPT_LOADER, scripts / "compat-typescript-loader.mjs")
        (typescript / "package.json").write_text(
            json.dumps({"name": "typescript", "main": "index.cjs"}),
            encoding="utf-8",
        )
        (typescript / "index.cjs").write_text(
            """exports.ModuleKind = { ESNext: 99 };
exports.ScriptTarget = { ES2022: 99 };
exports.DiagnosticCategory = { Error: 1 };
exports.transpileModule = (source) => ({
  outputText: source.replace(/:\\s*(?:number|string)\\b/g, ''),
});
exports.formatDiagnosticsWithColorAndContext = () => 'TypeScript compilation failed';
""",
            encoding="utf-8",
        )
        (source / "value.ts").write_text(
            'export const answer: number = 42;\n',
            encoding="utf-8",
        )
        entry = frontend / "entry.mjs"
        entry.write_text(
            "import { answer } from './src/value.ts';\nconsole.log(answer);\n",
            encoding="utf-8",
        )

        result = subprocess.run(
            [
                node,
                "--experimental-loader",
                "./scripts/compat-typescript-loader.mjs",
                "--disable-warning=ExperimentalWarning",
                "entry.mjs",
            ],
            cwd=frontend,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "42")


if __name__ == "__main__":
    unittest.main()
