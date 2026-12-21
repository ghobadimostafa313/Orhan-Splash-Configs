#!/usr/bin/env python3
import json
import os
import stat
import sys
import tempfile
from pathlib import Path


EXPECTED_SCRIPT = (
    "node --experimental-strip-types --disable-warning=ExperimentalWarning "
    "scripts/build-openapi.mjs"
)
COMPAT_SCRIPT = (
    "node --experimental-loader ./scripts/compat-typescript-loader.mjs "
    "--disable-warning=ExperimentalWarning scripts/build-openapi.mjs"
)


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: patch-panel-api-build.py FRONTEND_PACKAGE_JSON", file=sys.stderr)
        return 2

    package_path = Path(sys.argv[1])
    try:
        package = json.loads(package_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"ERROR: cannot read the pinned frontend package manifest: {error}", file=sys.stderr)
        return 1

    scripts = package.get("scripts")
    if not isinstance(scripts, dict) or scripts.get("gen:api") != EXPECTED_SCRIPT:
        print("ERROR: the pinned frontend API-generation command has changed.", file=sys.stderr)
        return 1

    scripts["gen:api"] = COMPAT_SCRIPT
    content = json.dumps(package, indent=2, ensure_ascii=False) + "\n"
    package_mode = stat.S_IMODE(package_path.stat().st_mode)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=package_path.parent, delete=False
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(content)
        os.chmod(temp_path, package_mode)
        os.replace(temp_path, package_path)
    except OSError as error:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        print(f"ERROR: cannot update the pinned frontend manifest: {error}", file=sys.stderr)
        return 1

    print("Configured frontend API generation to use the TypeScript compiler loader.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
