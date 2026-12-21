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
    def test_schedule_interval_bounds_and_systemd_application(self):
        for value in (1, 5, 1440):
            self.assertEqual(admin_backend.validate_interval(value), value)
        for value in (0, 1441, True, "5", 1.5):
            with self.subTest(value=value), self.assertRaises(xray_ads.ConfigError):
                admin_backend.validate_interval(value)

        with tempfile.TemporaryDirectory() as temp_dir:
            override = Path(temp_dir) / "timer.d" / "override.conf"
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                if args[0] == "systemctl" and args[1] == "show":
                    return subprocess.CompletedProcess(args, 0, "2026-12-21 13:30:00\n", "")
                return subprocess.CompletedProcess(args, 0, "", "")

            result = admin_backend.set_schedule(10, override_path=override, runner=runner)

            self.assertEqual(result["interval_minutes"], 10)
            self.assertIn("OnCalendar=\n", override.read_text(encoding="ascii"))
            self.assertIn("OnBootSec=10min\n", override.read_text(encoding="ascii"))
            self.assertIn("OnUnitActiveSec=10min\n", override.read_text(encoding="ascii"))
            self.assertIn(["systemctl", "restart", admin_backend.TIMER_UNIT], calls)
            self.assertEqual(calls[0], ["systemd-analyze", "timespan", "10min"])

    def test_failed_systemd_reload_restores_previous_schedule(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            override = Path(temp_dir) / "timer.d" / "override.conf"
            override.parent.mkdir()
            prior = b"[Timer]\nOnUnitActiveSec=5min\n"
            override.write_bytes(prior)
            calls = []

            def runner(args, **_kwargs):
                calls.append(args)
                if args == ["systemctl", "daemon-reload"] and calls.count(args) == 1:
                    return subprocess.CompletedProcess(args, 1, "", "")
                return subprocess.CompletedProcess(args, 0, "", "")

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
            override = Path(temp_dir) / "timer.d" / "override.conf"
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

            with self.assertRaisesRegex(xray_ads.ConfigError, "could not activate"):
                admin_backend.set_schedule(15, override_path=override, runner=runner)

            self.assertFalse(override.exists())
            self.assertIn(["systemctl", "stop", admin_backend.TIMER_UNIT], calls)
            self.assertIn(["systemctl", "disable", admin_backend.TIMER_UNIT], calls)
            self.assertNotIn(["systemctl", "restart", admin_backend.TIMER_UNIT], calls)

    def test_feed_crud_responses_and_events_never_include_secret_url(self):
        secret_url = "https://feeds.example/secret?token=do-not-show"
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            with (
                mock.patch.object(admin_backend, "FEEDS_FILE", root / "feeds.json"),
                mock.patch.object(admin_backend, "EVENTS_FILE", root / "events.json"),
                mock.patch.object(xray_ads, "validate_feed_url", side_effect=lambda value, **_: value),
                mock.patch.object(xray_ads, "_validate_feed_payload"),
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
            self.assertEqual(event_rows[-1]["event"], "sync_failed")
            self.assertNotIn("url", json.dumps(event_rows))


if __name__ == "__main__":
    unittest.main()
