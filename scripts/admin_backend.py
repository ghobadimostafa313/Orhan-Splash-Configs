#!/usr/bin/python3
"""Root-owned, allowlisted operations for the Fragment Ads web panel."""

from __future__ import annotations

import json
import os
import platform
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import xray_ads


FEEDS_FILE = Path("/etc/x-ui/ads-feeds.json")
STATE_DIR = Path("/var/lib/fragment-ads")
STATE_FILE = STATE_DIR / "status.json"
EVENTS_FILE = STATE_DIR / "events.json"
BACKUP_DIR = Path("/etc/x-ui/backups")
TIMER_OVERRIDE = Path(
    "/etc/systemd/system/fragment-ads-feed-update.timer.d/override.conf"
)
UPDATE_COMMAND = "/usr/local/sbin/fragment-ads-update-feed"
FEED_SERVICE_UNIT = "fragment-ads-feed-update.service"
TIMER_UNIT = "fragment-ads-feed-update.timer"
SERVICE_UNIT = "x-ui.service"
INTERVAL_MIN = 1
INTERVAL_MAX = 1440
NEXT_RUN_RETRIES = 10
NEXT_RUN_POLL_SECONDS = 0.5
BACKUP_ID_RE = re.compile(r"feed-[0-9]{8}T[0-9]{6}Z-[0-9]+")


def _fail(message: str) -> None:
    raise xray_ads.ConfigError(message)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _read_json(path: Path, *, maximum: int = 64 * 1024) -> Any:
    if path.is_symlink() or not path.is_file():
        _fail("A protected management file is missing or unsafe.")
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            _fail("A protected management file is unsafe or too large.")
        if os.name == "posix" and (
            info.st_mode & 0o077
            or info.st_nlink != 1
            or (os.geteuid() == 0 and info.st_uid != 0)
        ):
            _fail("A protected management file must be root-only.")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        _fail("A protected management file could not be read.")


def _write_json(path: Path, value: Any) -> None:
    xray_ads._private_write(
        path,
        (json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n").encode(),
    )


def validate_interval(value: Any) -> int:
    if type(value) is not int or not INTERVAL_MIN <= value <= INTERVAL_MAX:
        _fail(f"Update interval must be a whole number from {INTERVAL_MIN} to {INTERVAL_MAX} minutes.")
    return value


def append_event(path: Path, event: dict[str, str]) -> None:
    events: list[dict[str, str]] = []
    if path.exists():
        loaded = _read_json(path, maximum=128 * 1024)
        if not isinstance(loaded, list) or any(
            not isinstance(item, dict)
            or set(item) != {"time", "event", "feed_id"}
            for item in loaded
        ):
            _fail("The protected event history is malformed.")
        events = loaded
    events.append(event)
    _write_json(path, events[-50:])


def record_sync_status(
    status_path: Path,
    events_path: Path,
    success: bool,
) -> None:
    previous: dict[str, Any] = {}
    if status_path.exists() and not status_path.is_symlink():
        try:
            loaded = _read_json(status_path)
            if isinstance(loaded, dict):
                previous = loaded
        except xray_ads.ConfigError:
            raise
    now = _now()
    result = {
        "last_run_at": now,
        "run_id": os.urandom(16).hex(),
        "last_result": "success" if success else "failed",
        "last_success_at": now if success else previous.get("last_success_at"),
    }
    _write_json(status_path, result)
    append_event(
        events_path,
        {"time": now, "event": "sync_succeeded" if success else "sync_failed", "feed_id": ""},
    )


def _run(
    args: list[str],
    *,
    timeout: int = 30,
    env: dict[str, str] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    try:
        return runner(
            args, check=False, capture_output=True, text=True, timeout=timeout,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        _fail("The requested system operation failed.")


def apply_feed_update(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    via_service: bool = False,
) -> None:
    command = (
        ["systemctl", "start", "--no-block", FEED_SERVICE_UNIT]
        if via_service
        else [UPDATE_COMMAND]
    )
    result = _run(command, timeout=300, runner=runner)
    if result.returncode != 0:
        _fail("Feed synchronization failed; the previous active Xray configuration was preserved.")


def _timer_state(
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> tuple[bool, bool]:
    active_result = _run(
        ["systemctl", "is-active", "--quiet", TIMER_UNIT], runner=runner
    )
    if active_result.returncode not in {0, 3}:
        _fail("systemd could not determine whether the feed timer is active.")
    active = active_result.returncode == 0
    enabled_result = _run(["systemctl", "is-enabled", TIMER_UNIT], runner=runner)
    enabled_status = enabled_result.stdout.strip()
    if enabled_status not in {"enabled", "disabled"}:
        _fail("systemd could not determine whether the feed timer is enabled.")
    enabled = enabled_status == "enabled"
    return active, enabled


def _disable_feed_timer(
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    result = _run(["systemctl", "disable", "--now", TIMER_UNIT], runner=runner)
    if result.returncode != 0:
        _fail("systemd could not disable the feed timer.")
    active_result = _run(
        ["systemctl", "is-active", "--quiet", TIMER_UNIT], runner=runner
    )
    if active_result.returncode != 3:
        _fail("The feed timer is still active after the disable request.")


def _restore_timer_state(
    state: tuple[bool, bool],
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> bool:
    active, enabled = state
    enable_command = (
        ["systemctl", "enable", TIMER_UNIT]
        if enabled
        else ["systemctl", "disable", TIMER_UNIT]
    )
    if _run(enable_command, runner=runner).returncode != 0:
        return False
    active_command = (
        ["systemctl", "start", TIMER_UNIT]
        if active
        else ["systemctl", "stop", TIMER_UNIT]
    )
    return _run(active_command, runner=runner).returncode == 0


def _timer_next_run(
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> tuple[bool, str]:
    result = _run(
        ["systemctl", "show", "-p", "NextElapseUSecRealtime", "--value", TIMER_UNIT],
        runner=runner,
    )
    if result.returncode != 0:
        return False, ""
    next_time = result.stdout.strip()
    if next_time and next_time.lower() not in {"-", "n/a", "never", "0"}:
        return True, next_time[:120]

    result = _run(
        [
            "systemctl",
            "list-timers",
            "--all",
            "--no-legend",
            "--no-pager",
            "--full",
            TIMER_UNIT,
        ],
        env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"},
        runner=runner,
    )
    if result.returncode != 0:
        return False, ""
    for line in result.stdout.splitlines():
        fields = line.split()
        if TIMER_UNIT not in fields:
            continue
        unit_index = fields.index(TIMER_UNIT)
        if (
            unit_index < 4
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", fields[1])
            or not re.fullmatch(r"\d{2}:\d{2}:\d{2}", fields[2])
        ):
            continue
        next_time = " ".join(fields[:4])
        if next_time.lower() not in {"-", "n/a", "never", "0"}:
            return True, next_time[:120]
    return True, ""


def _wait_for_next_run(
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    for attempt in range(NEXT_RUN_RETRIES):
        query_succeeded, next_time = _timer_next_run(runner)
        if not query_succeeded:
            _fail("Could not verify the update timer's next run.")
        if next_time:
            return next_time
        if attempt + 1 < NEXT_RUN_RETRIES:
            time.sleep(NEXT_RUN_POLL_SECONDS)
    _fail("The update timer has no scheduled next run.")


def get_status(
    *,
    state_file: Path = STATE_FILE,
    events_file: Path = EVENTS_FILE,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    def command_ok(args: list[str]) -> bool:
        return _run(args, runner=runner).returncode == 0

    def command_text(args: list[str], timeout: int = 10) -> str:
        result = _run(args, timeout=timeout, runner=runner)
        return result.stdout.strip()[:120] if result.returncode == 0 else ""

    last_run: dict[str, Any] = {}
    if state_file.exists():
        try:
            loaded = _read_json(state_file)
            if isinstance(loaded, dict):
                last_run = loaded
        except xray_ads.ConfigError:
            last_run = {"last_result": "unavailable"}
    events: list[dict[str, str]] = []
    if events_file.exists():
        try:
            loaded_events = _read_json(events_file, maximum=128 * 1024)
            if isinstance(loaded_events, list):
                events = [
                    {"time": item["time"], "event": item["event"]}
                    for item in loaded_events[-10:]
                    if isinstance(item, dict)
                    and isinstance(item.get("time"), str)
                    and isinstance(item.get("event"), str)
                ]
        except xray_ads.ConfigError:
            events = [{"time": "", "event": "event_history_unavailable"}]
    arch = "arm64" if platform.machine().lower() in {"aarch64", "arm64"} else "amd64"
    xray = Path(f"/usr/local/x-ui/bin/xray-linux-{arch}")
    version = command_text([str(xray), "version"])
    xray_healthy = False
    config = Path("/usr/local/x-ui/bin/config.json")
    if xray.is_file() and config.is_file():
        result = _run(
            [str(xray), "run", "-test", "-c", str(config)],
            timeout=30,
            env={**os.environ, "XRAY_LOCATION_ASSET": "/opt/xui-egress"},
            runner=runner,
        )
        xray_healthy = result.returncode == 0
    _, next_run = _timer_next_run(runner)
    interval = 5
    if TIMER_OVERRIDE.is_file() and not TIMER_OVERRIDE.is_symlink():
        try:
            match = re.search(
                r"(?m)^OnUnitActiveSec=([1-9][0-9]*)min$",
                TIMER_OVERRIDE.read_text(encoding="ascii"),
            )
            if match:
                interval = int(match.group(1))
        except OSError:
            interval = 5
    return {
        "service_active": command_ok(["systemctl", "is-active", "--quiet", SERVICE_UNIT]),
        "timer_active": command_ok(["systemctl", "is-active", "--quiet", TIMER_UNIT]),
        "timer_enabled": command_text(["systemctl", "is-enabled", TIMER_UNIT]) == "enabled",
        "next_run": next_run or "not scheduled",
        "interval_minutes": interval,
        "xray_version": version.splitlines()[0][:80] if version else "unavailable",
        "xray_healthy": xray_healthy,
        "last_run_at": last_run.get("last_run_at", "never"),
        "run_id": last_run.get("run_id", ""),
        "last_result": last_run.get("last_result", "not run"),
        "last_success_at": last_run.get("last_success_at", "never"),
        "events": events,
    }


def _schedule_spec(minutes: int) -> str:
    interval = validate_interval(minutes)
    return f"{interval}min"


def set_schedule(
    minutes: Any,
    *,
    override_path: Path = TIMER_OVERRIDE,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    interval = validate_interval(minutes)
    feeds = xray_ads.read_feed_catalog(FEEDS_FILE, allow_missing=True)
    if not feeds:
        _disable_feed_timer(runner)
        _fail("Add and validate at least one feed before configuring scheduled updates.")
    spec = _schedule_spec(interval)
    analysis = _run(["systemd-analyze", "timespan", spec], runner=runner)
    if analysis.returncode != 0:
        _fail("systemd rejected the requested update interval.")
    timer_active_before, timer_enabled_before = _timer_state(runner)
    previous = None
    if override_path.exists():
        if override_path.is_symlink() or not override_path.is_file():
            _fail("The timer override path is unsafe.")
        previous = override_path.read_bytes()
    content = (
        "[Timer]\n"
        "OnCalendar=\n"
        "OnBootSec=\n"
        "OnActiveSec=\n"
        f"OnActiveSec={spec}\n"
        "OnUnitActiveSec=\n"
        f"OnUnitActiveSec={spec}\n"
        "AccuracySec=1s\n"
    ).encode("ascii")
    try:
        xray_ads._private_write(override_path, content, mode=0o644)
        if _run(["systemctl", "daemon-reload"], runner=runner).returncode != 0:
            _fail("systemd could not reload the update schedule.")
        start_command = (
            ["systemctl", "restart", TIMER_UNIT]
            if timer_active_before else ["systemctl", "enable", "--now", TIMER_UNIT]
        )
        if _run(start_command, runner=runner).returncode != 0:
            _fail("systemd could not activate the update schedule.")
        if _run(
            ["systemctl", "is-active", "--quiet", TIMER_UNIT], runner=runner
        ).returncode != 0:
            _fail("The update timer is not active after the change.")
        next_time = _wait_for_next_run(runner)
    except Exception:
        rollback_ok = True
        try:
            if previous is None:
                override_path.unlink(missing_ok=True)
            else:
                xray_ads._private_write(override_path, previous, mode=0o644)
            rollback_ok = _run(
                ["systemctl", "daemon-reload"], runner=runner
            ).returncode == 0
            if timer_active_before:
                rollback_ok = _run(
                    ["systemctl", "restart", TIMER_UNIT], runner=runner
                ).returncode == 0 and rollback_ok
            else:
                rollback_ok = _run(
                    ["systemctl", "stop", TIMER_UNIT], runner=runner
                ).returncode == 0 and rollback_ok
                if not timer_enabled_before:
                    rollback_ok = _run(
                        ["systemctl", "disable", TIMER_UNIT], runner=runner
                    ).returncode == 0 and rollback_ok
        except (OSError, xray_ads.ConfigError):
            rollback_ok = False
        if not rollback_ok:
            _fail("The schedule update failed and systemd could not fully restore the previous timer state.")
        raise
    return {"interval_minutes": interval, "next_run": next_time}


def list_backups(backup_root: Path = BACKUP_DIR) -> list[dict[str, str]]:
    if not backup_root.is_dir() or backup_root.is_symlink():
        return []
    results = []
    for folder in sorted(backup_root.iterdir(), reverse=True):
        if (
            not BACKUP_ID_RE.fullmatch(folder.name)
            or folder.is_symlink()
            or not folder.is_dir()
        ):
            continue
        catalog = folder / "ads-feeds.json"
        if catalog.is_file() and not catalog.is_symlink():
            results.append({"id": folder.name, "created": folder.name[5:20]})
    return results[:50]


def restore_backup(
    backup_id: Any,
    *,
    catalog_file: Path = FEEDS_FILE,
    backup_root: Path = BACKUP_DIR,
    updater: Callable[[], None] | None = None,
) -> dict[str, str]:
    if not isinstance(backup_id, str) or not BACKUP_ID_RE.fullmatch(backup_id):
        _fail("The selected backup ID is invalid.")
    if backup_root.is_symlink():
        _fail("The backup directory is unsafe.")
    backup_catalog = backup_root / backup_id / "ads-feeds.json"
    feeds = xray_ads.read_feed_catalog(backup_catalog)
    old_bytes = catalog_file.read_bytes() if catalog_file.is_file() and not catalog_file.is_symlink() else None
    if catalog_file.is_file() and not catalog_file.is_symlink():
        current_feeds = xray_ads.read_feed_catalog(catalog_file)
        backup_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        snapshot_id = f"feed-{stamp}-{os.getpid()}"
        sequence = 0
        while (backup_root / snapshot_id).exists():
            sequence += 1
            snapshot_id = f"feed-{stamp}-{os.getpid() + sequence}"
        snapshot_dir = backup_root / snapshot_id
        snapshot_dir.mkdir(mode=0o700)
        xray_ads.write_feed_catalog(snapshot_dir / "ads-feeds.json", current_feeds)
    timer_state = _timer_state(subprocess.run) if not feeds else None
    xray_ads.write_feed_catalog(catalog_file, feeds)
    try:
        if not feeds:
            _disable_feed_timer(subprocess.run)
        (updater or apply_feed_update)()
    except (xray_ads.ConfigError, OSError) as exc:
        if old_bytes is None:
            catalog_file.unlink(missing_ok=True)
        else:
            xray_ads._private_write(catalog_file, old_bytes)
        rollback_ok = (
            timer_state is None
            or _restore_timer_state(timer_state, subprocess.run)
        )
        if not rollback_ok:
            _fail("Backup restore failed and the previous feed or timer state could not be fully restored.")
        raise exc
    return {"status": "restored"}


def remove_feed(
    feed_id: Any,
    *,
    catalog_file: Path | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    updater: Callable[[], None] | None = None,
) -> list[dict[str, str]]:
    catalog_file = FEEDS_FILE if catalog_file is None else catalog_file
    old_feeds = xray_ads.read_feed_catalog(catalog_file)
    old_bytes = catalog_file.read_bytes()
    remaining = [entry for entry in old_feeds if entry["id"] != feed_id]
    if len(remaining) == len(old_feeds):
        _fail("The selected feed does not exist.")
    timer_state = _timer_state(runner) if not remaining else None
    result = xray_ads.remove_feed_from_catalog(catalog_file, feed_id)
    update = updater or (lambda: apply_feed_update(runner=runner))
    try:
        if not remaining:
            _disable_feed_timer(runner)
        update()
    except (xray_ads.ConfigError, OSError) as exc:
        xray_ads._private_write(catalog_file, old_bytes)
        rollback_ok = (
            timer_state is None
            or _restore_timer_state(timer_state, runner)
        )
        if not rollback_ok:
            _fail("Feed removal failed and the previous feed or timer state could not be fully restored.")
        raise exc
    return result


def dispatch(request: Any) -> dict[str, Any]:
    if not isinstance(request, dict) or not isinstance(request.get("action"), str):
        _fail("The management request is invalid.")
    action = request["action"]
    allowed_fields = {
        "list_feeds": {"action"},
        "add_feed": {"action", "url"},
        "replace_feed": {"action", "feed_id", "url"},
        "remove_feed": {"action", "feed_id"},
        "apply": {"action"},
        "status": {"action"},
        "set_schedule": {"action", "minutes"},
        "list_backups": {"action"},
        "restore_backup": {"action", "backup_id"},
    }
    if action not in allowed_fields or set(request) - allowed_fields[action]:
        _fail("The management action is not supported.")
    if action == "list_feeds":
        return {"feeds": xray_ads.redacted_feed_list(
            xray_ads.read_feed_catalog(FEEDS_FILE, allow_missing=True)
        )}
    if action == "add_feed":
        result = xray_ads.add_feed_to_catalog(FEEDS_FILE, request.get("url"))
        append_event(EVENTS_FILE, {"time": _now(), "event": "feed_added", "feed_id": result["id"]})
        return {"feed": result}
    if action == "replace_feed":
        result = xray_ads.replace_feed_in_catalog(
            FEEDS_FILE, request.get("feed_id"), request.get("url")
        )
        append_event(EVENTS_FILE, {"time": _now(), "event": "feed_replaced", "feed_id": result["id"]})
        return {"feed": result}
    if action == "remove_feed":
        feed_id = request.get("feed_id")
        result = remove_feed(feed_id)
        append_event(EVENTS_FILE, {"time": _now(), "event": "feed_removed", "feed_id": feed_id})
        return {"feeds": result}
    if action == "apply":
        if not xray_ads.read_feed_catalog(FEEDS_FILE, allow_missing=True):
            _disable_feed_timer(subprocess.run)
            _fail("Add and validate at least one feed before synchronizing.")
        apply_feed_update(via_service=True)
        return {"status": "synchronizing"}
    if action == "status":
        return get_status()
    if action == "set_schedule":
        result = set_schedule(request.get("minutes"))
        append_event(
            EVENTS_FILE,
            {"time": _now(), "event": f"schedule_set_{result['interval_minutes']}m", "feed_id": ""},
        )
        return result
    if action == "list_backups":
        return {"backups": list_backups()}
    if action == "restore_backup":
        restore_backup(request.get("backup_id"))
        append_event(EVENTS_FILE, {"time": _now(), "event": "backup_restored", "feed_id": ""})
        return {"status": "restored"}
    _fail("The management action is not supported.")


def main() -> int:
    if os.geteuid() != 0:
        print("ERROR: privileged helper must run as root.", file=sys.stderr)
        return 1
    if sys.argv[1:] == ["--record-sync", "success"] or sys.argv[1:] == [
        "--record-sync", "failed"
    ]:
        try:
            record_sync_status(
                STATE_FILE, EVENTS_FILE, success=sys.argv[2] == "success"
            )
        except (xray_ads.ConfigError, OSError):
            print("ERROR: dashboard sync status could not be saved.", file=sys.stderr)
            return 1
        return 0
    if sys.argv[1:]:
        print("ERROR: unsupported privileged helper arguments.", file=sys.stderr)
        return 2
    try:
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            _fail("The management request is too large.")
        request = json.loads(raw)
        response = dispatch(request)
        print(json.dumps({"ok": True, "data": response}, separators=(",", ":")))
    except (xray_ads.ConfigError, json.JSONDecodeError) as exc:
        message = str(exc) if isinstance(exc, xray_ads.ConfigError) else "The management request is invalid."
        print(json.dumps({"ok": False, "error": message}, separators=(",", ":")))
        return 1
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": "The management operation failed."}, separators=(",", ":")))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
