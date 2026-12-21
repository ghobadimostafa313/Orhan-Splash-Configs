import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import admin_backend
import xray_ads


class AdminBackendTests(unittest.TestCase):
    @staticmethod
    def write_feed_catalog(path):
        xray_ads.write_feed_catalog(
            path,
            [{"id": "0123456789abcdef", "url": "https://feed.example/config.json"}],
        )

    def test_schedule_interval_bounds_and_systemd_application(self):
        for value in (1, 5, 1440):
            self.assertEqual(admin_backend.validate_interval(value), value)
        for value in (0, 1441, True, "5", 1.5):
            with self.subTest(value=value), self.assertRaises(xray_ads.ConfigError):
                admin_backend.validate_interval(value)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            override = root / "timer.d" / "override.conf"
            catalog = root / "feeds.json"
            self.write_feed_catalog(catalog)
            calls = []
            show_count = 0

            def runner(args, **_kwargs):
                nonlocal show_count
                calls.append(args)
                if args == ["systemctl", "is-enabled", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 0, "enabled\n", "")
                if args[0] == "systemctl" and args[1] == "show":
                    show_count += 1
                    next_run = "-" if show_count == 1 else "2026-12-21 13:30:00"
                    return subprocess.CompletedProcess(args, 0, f"{next_run}\n", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with (
                mock.patch.object(admin_backend, "FEEDS_FILE", catalog),
                mock.patch.object(admin_backend.time, "sleep"),
            ):
                result = admin_backend.set_schedule(10, override_path=override, runner=runner)

            self.assertEqual(result["interval_minutes"], 10)
            self.assertEqual(result["next_run"], "2026-12-21 13:30:00")
            self.assertIn("OnCalendar=\n", override.read_text(encoding="ascii"))
            self.assertIn("OnBootSec=\n", override.read_text(encoding="ascii"))
            self.assertIn("OnActiveSec=10min\n", override.read_text(encoding="ascii"))
            self.assertIn("OnUnitActiveSec=10min\n", override.read_text(encoding="ascii"))
            self.assertIn(["systemctl", "restart", admin_backend.TIMER_UNIT], calls)
            self.assertEqual(calls[0], ["systemd-analyze", "timespan", "10min"])
            self.assertEqual(show_count, 2)

    def test_schedule_accepts_monotonic_timer_with_next_run(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            override = root / "timer.d" / "override.conf"
            catalog = root / "feeds.json"
            self.write_feed_catalog(catalog)
            next_run = (
                "Mon 2026-12-21 12:27:52 UTC 1min 23s left - - "
                f"{admin_backend.TIMER_UNIT} {admin_backend.FEED_SERVICE_UNIT}\n"
            )
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                if args == [
                    "systemctl",
                    "show",
                    "-p",
                    "NextElapseUSecRealtime",
                    "--value",
                    admin_backend.TIMER_UNIT,
                ]:
                    return subprocess.CompletedProcess(args, 0, "-\n", "")
                if args[:2] == ["systemctl", "list-timers"]:
                    return subprocess.CompletedProcess(args, 0, next_run, "")
                if args == ["systemctl", "is-enabled", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 0, "enabled\n", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(admin_backend, "FEEDS_FILE", catalog):
                result = admin_backend.set_schedule(
                    2, override_path=override, runner=runner
                )

            self.assertEqual(result["interval_minutes"], 2)
            self.assertEqual(result["next_run"], "Mon 2026-12-21 12:27:52 UTC")
            self.assertIn("OnActiveSec=2min\n", override.read_text(encoding="ascii"))
            self.assertIn("OnUnitActiveSec=2min\n", override.read_text(encoding="ascii"))
            self.assertIn(
                [
                    "systemctl",
                    "list-timers",
                    "--all",
                    "--no-legend",
                    "--no-pager",
                    "--full",
                    admin_backend.TIMER_UNIT,
                ],
                calls,
            )

    def test_failed_systemd_reload_restores_previous_schedule(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            override = root / "timer.d" / "override.conf"
            catalog = root / "feeds.json"
            self.write_feed_catalog(catalog)
            override.parent.mkdir()
            prior = b"[Timer]\nOnUnitActiveSec=5min\n"
            override.write_bytes(prior)
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                if args == ["systemctl", "is-active", "--quiet", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 0, "", "")
                if args == ["systemctl", "is-enabled", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 0, "enabled\n", "")
                if args == ["systemctl", "daemon-reload"] and calls.count(args) == 1:
                    return subprocess.CompletedProcess(args, 1, "", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(admin_backend, "FEEDS_FILE", catalog):
                with self.assertRaisesRegex(xray_ads.ConfigError, "could not reload"):
                    admin_backend.set_schedule(15, override_path=override, runner=runner)

            self.assertEqual(override.read_bytes(), prior)
            self.assertGreaterEqual(calls.count(["systemctl", "daemon-reload"]), 2)

    def test_invalid_schedule_never_mutates_timer(self):
        runner = mock.Mock()
        with tempfile.TemporaryDirectory() as temp_dir:
            override = Path(temp_dir) / "override.conf"
            with self.assertRaises(xray_ads.ConfigError):
                admin_backend.set_schedule(0, override_path=override, runner=runner)
        runner.assert_not_called()

    def test_failed_schedule_preserves_an_inactive_disabled_timer(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            override = root / "timer.d" / "override.conf"
            catalog = root / "feeds.json"
            self.write_feed_catalog(catalog)
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                if args == ["systemctl", "is-active", "--quiet", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 3, "", "")
                if args == ["systemctl", "is-enabled", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 1, "disabled\n", "")
                if args == ["systemctl", "enable", "--now", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 1, "", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(admin_backend, "FEEDS_FILE", catalog):
                with self.assertRaisesRegex(xray_ads.ConfigError, "could not activate"):
                    admin_backend.set_schedule(15, override_path=override, runner=runner)

            self.assertFalse(override.exists())
            self.assertIn(["systemctl", "stop", admin_backend.TIMER_UNIT], calls)
            self.assertIn(["systemctl", "disable", admin_backend.TIMER_UNIT], calls)
            self.assertNotIn(["systemctl", "restart", admin_backend.TIMER_UNIT], calls)

    def test_schedule_is_refused_and_timer_disabled_when_feed_catalog_is_empty(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = Path(temp_dir) / "feeds.json"
            xray_ads.initialize_empty_feed_catalog(catalog)
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                if args == ["systemctl", "is-active", "--quiet", admin_backend.TIMER_UNIT]:
                    return subprocess.CompletedProcess(args, 3, "", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(admin_backend, "FEEDS_FILE", catalog):
                with self.assertRaisesRegex(xray_ads.ConfigError, "at least one feed"):
                    admin_backend.set_schedule(5, runner=runner)

            self.assertIn(["systemctl", "disable", "--now", admin_backend.TIMER_UNIT], calls)
            self.assertNotIn(["systemd-analyze", "timespan", "5min"], calls)

    def test_missing_timer_does_not_stop_panel_or_change_feed_catalog(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = Path(temp_dir) / "feeds.json"
            original = [{"id": "0123456789abcdef", "url": "https://feed.example/config.json"}]
            xray_ads.write_feed_catalog(catalog, original)
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                if args == ["systemd-analyze", "timespan", "10min"]:
                    return subprocess.CompletedProcess(args, 0, "10min", "")
                return subprocess.CompletedProcess(args, 4, "", "Unit not found")

            with mock.patch.object(admin_backend, "FEEDS_FILE", catalog):
                with self.assertRaisesRegex(
                    xray_ads.ConfigError, "could not determine whether the feed timer is active"
                ):
                    admin_backend.set_schedule(10, runner=runner)

            self.assertEqual(xray_ads.read_feed_catalog(catalog), original)
            self.assertEqual(calls, [
                ["systemd-analyze", "timespan", "10min"],
                ["systemctl", "is-active", "--quiet", admin_backend.TIMER_UNIT],
            ])
            self.assertNotIn(["systemctl", "stop", admin_backend.SERVICE_UNIT], calls)

    def test_feed_crud_responses_and_events_never_include_secret_url(self):
        secret_url = "https://feeds.example/secret?token=do-not-show"
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            with (
                mock.patch.object(admin_backend, "FEEDS_FILE", root / "feeds.json"),
                mock.patch.object(admin_backend, "EVENTS_FILE", root / "events.json"),
                mock.patch.object(xray_ads, "validate_feed_url", side_effect=lambda value, **_: value),
                mock.patch.object(xray_ads, "_validate_feed_payload"),
                mock.patch.object(admin_backend, "apply_feed_update"),
                mock.patch.object(admin_backend, "_timer_state", return_value=(False, False)),
                mock.patch.object(admin_backend, "_disable_feed_timer"),
            ):
                added = admin_backend.dispatch({"action": "add_feed", "url": secret_url})
                listing = admin_backend.dispatch({"action": "list_feeds"})
                feed_id = added["feed"]["id"]
                replacement = admin_backend.dispatch({
                    "action": "replace_feed",
                    "feed_id": feed_id,
                    "url": "https://feeds.example/new?token=also-secret",
                })
                removed = admin_backend.dispatch({"action": "remove_feed", "feed_id": feed_id})

            output = json.dumps([added, listing, replacement, removed])
            self.assertNotIn(secret_url, output)
            self.assertNotIn("also-secret", output)
            self.assertEqual(listing["feeds"][0]["id"], feed_id)
            self.assertNotIn("url", listing["feeds"][0])
            self.assertEqual(removed["feeds"], [])
            event_text = (root / "events.json").read_text(encoding="utf-8")
            self.assertNotIn("secret", event_text)
            self.assertNotIn("feeds.example", event_text)

    def test_removing_last_feed_disables_timer_then_applies_empty_catalog(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            catalog = root / "feeds.json"
            self.write_feed_catalog(catalog)
            events = root / "events.json"
            operations = []

            with (
                mock.patch.object(admin_backend, "FEEDS_FILE", catalog),
                mock.patch.object(admin_backend, "EVENTS_FILE", events),
                mock.patch.object(admin_backend, "_timer_state", return_value=(True, True)),
                mock.patch.object(
                    admin_backend,
                    "_disable_feed_timer",
                    side_effect=lambda _runner: operations.append("disable"),
                ),
                mock.patch.object(
                    admin_backend,
                    "apply_feed_update",
                    side_effect=lambda **_kwargs: operations.append("sync"),
                ),
            ):
                admin_backend.dispatch({
                    "action": "remove_feed",
                    "feed_id": "0123456789abcdef",
                })

            self.assertEqual(operations, ["disable", "sync"])
            self.assertEqual(xray_ads.read_feed_catalog(catalog), [])

    def test_last_feed_removal_failure_restores_catalog_and_timer(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            catalog = root / "feeds.json"
            original = [{"id": "0123456789abcdef", "url": "https://feed.example/config.json"}]
            xray_ads.write_feed_catalog(catalog, original)
            with (
                mock.patch.object(admin_backend, "_timer_state", return_value=(True, True)),
                mock.patch.object(admin_backend, "_disable_feed_timer"),
                mock.patch.object(
                    admin_backend,
                    "apply_feed_update",
                    side_effect=xray_ads.ConfigError("sync failed"),
                ),
                mock.patch.object(admin_backend, "_restore_timer_state", return_value=True) as restore,
            ):
                with self.assertRaisesRegex(xray_ads.ConfigError, "sync failed"):
                    admin_backend.remove_feed(
                        original[0]["id"],
                        catalog_file=catalog,
                    )

            self.assertEqual(xray_ads.read_feed_catalog(catalog), original)
            restore.assert_called_once_with((True, True), mock.ANY)

    def test_invalid_feed_validation_does_not_create_catalog_or_reveal_url(self):
        secret_url = "https://feeds.example/private?token=secret"
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            with (
                mock.patch.object(admin_backend, "FEEDS_FILE", root / "feeds.json"),
                mock.patch.object(admin_backend, "EVENTS_FILE", root / "events.json"),
                mock.patch.object(xray_ads, "validate_feed_url", return_value=secret_url),
                mock.patch.object(
                    xray_ads, "_validate_feed_payload",
                    side_effect=xray_ads.ConfigError("The feed uses an unsupported outbound protocol."),
                ),
            ):
                with self.assertRaisesRegex(xray_ads.ConfigError, "unsupported outbound"):
                    admin_backend.dispatch({"action": "add_feed", "url": secret_url})
            self.assertFalse((root / "feeds.json").exists())
            self.assertFalse((root / "events.json").exists())

    def test_unknown_actions_and_unexpected_fields_are_rejected(self):
        for request in (
            {"action": "run_command", "command": "id"},
            {"action": "list_feeds", "url": "https://secret.example"},
        ):
            with self.subTest(request=request), self.assertRaisesRegex(
                xray_ads.ConfigError, "not supported"
            ):
                admin_backend.dispatch(request)

    def test_restore_failure_rolls_catalog_back_and_backup_list_is_redacted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            backup_id = "feed-20261221T131905Z-123"
            backup_dir = root / "backups" / backup_id
            backup_dir.mkdir(parents=True)
            catalog = root / "feeds.json"
            old = [{"id": "0123456789abcdef", "url": "https://old.example/private"}]
            newer = [{"id": "fedcba9876543210", "url": "https://new.example/private"}]
            xray_ads.write_feed_catalog(catalog, old)
            xray_ads.write_feed_catalog(backup_dir / "ads-feeds.json", newer)

            backups = admin_backend.list_backups(root / "backups")
            self.assertEqual(backups, [{"id": backup_id, "created": "20261221T131905"}])
            self.assertNotIn("private", json.dumps(backups))

            def fail_update():
                raise xray_ads.ConfigError("reload failed")

            with self.assertRaisesRegex(xray_ads.ConfigError, "reload failed"):
                admin_backend.restore_backup(
                    backup_id, catalog_file=catalog, backup_root=root / "backups",
                    updater=fail_update,
                )
            self.assertEqual(xray_ads.read_feed_catalog(catalog), old)
            created_backups = admin_backend.list_backups(root / "backups")
            snapshots = [item for item in created_backups if item["id"] != backup_id]
            self.assertEqual(len(snapshots), 1)
            self.assertEqual(
                xray_ads.read_feed_catalog(root / "backups" / snapshots[0]["id"] / "ads-feeds.json"),
                old,
            )

    def test_sync_failure_keeps_last_success_and_records_redacted_event(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            status = Path(temp_dir) / "status.json"
            events = Path(temp_dir) / "events.json"
            admin_backend.record_sync_status(status, events, success=True)
            first = json.loads(status.read_text(encoding="utf-8"))
            admin_backend.record_sync_status(status, events, success=False)
            second = json.loads(status.read_text(encoding="utf-8"))
            event_rows = json.loads(events.read_text(encoding="utf-8"))

            self.assertEqual(second["last_result"], "failed")
            self.assertEqual(second["last_success_at"], first["last_success_at"])
            self.assertNotEqual(second["run_id"], first["run_id"])
            self.assertEqual(event_rows[-1]["event"], "sync_failed")
            self.assertNotIn("url", json.dumps(event_rows))

    def test_apply_action_queues_sync_outside_panel_service(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = Path(temp_dir) / "feeds.json"
            self.write_feed_catalog(catalog)
            with (
                mock.patch.object(admin_backend, "FEEDS_FILE", catalog),
                mock.patch.object(admin_backend, "apply_feed_update") as updater,
            ):
                result = admin_backend.dispatch({"action": "apply"})

            self.assertEqual(result, {"status": "synchronizing"})
            updater.assert_called_once_with(via_service=True)

    def test_sync_uses_independent_systemd_service_and_preserves_catalog_on_failure(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            catalog = Path(temp_dir) / "feeds.json"
            original = [{"id": "0123456789abcdef", "url": "https://feed.example/config.json"}]
            xray_ads.write_feed_catalog(catalog, original)
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                return subprocess.CompletedProcess(args, 1, "", "Unit not found")

            with (
                mock.patch.object(admin_backend, "FEEDS_FILE", catalog),
                mock.patch.object(admin_backend, "UPDATE_COMMAND", "/usr/local/sbin/unused"),
            ):
                with self.assertRaisesRegex(
                    xray_ads.ConfigError, "previous active Xray configuration was preserved"
                ):
                    admin_backend.apply_feed_update(runner=runner, via_service=True)

            self.assertEqual(xray_ads.read_feed_catalog(catalog), original)
            self.assertEqual(
                calls,
                [["systemctl", "start", "--no-block", admin_backend.FEED_SERVICE_UNIT]],
            )
            self.assertNotIn(["systemctl", "stop", admin_backend.SERVICE_UNIT], calls)


if __name__ == "__main__":
    unittest.main()
