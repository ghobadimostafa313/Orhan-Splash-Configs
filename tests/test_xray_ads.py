import copy
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from shutil import copyfile, which
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import xray_ads as installer


def endpoint(index, **extra):
    return {
        "tag": f"untrusted-{index}",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": f"edge-{index}.example.net",
                    "port": 443,
                    "users": [{"id": f"00000000-0000-4000-8000-{index:012d}", "encryption": "none"}],
                }
            ]
        },
        "streamSettings": {"network": "tcp", "security": "tls"},
        **extra,
    }


def feed_doc():
    return {
        "inbounds": [{"listen": "0.0.0.0", "port": 1}],
        "routing": {"rules": [{"outboundTag": "attacker"}]},
        "outbounds": [endpoint(i) for i in range(1, 6)]
        + [{"protocol": "blackhole", "tag": "ignored-untrusted-outbound"}],
        "policy": {"system": {"statsInboundUplink": True}},
    }


def legacy_config(index, redirect="82.110.230.225:27774"):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{"tag": "untrusted-inbound", "port": 1080}],
        "routing": {"rules": [{"outboundTag": "untrusted"}]},
        "mux": {"enabled": True},
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": f"vless-{index}.example.net",
                            "port": 443,
                            "users": [
                                {
                                    "id": f"00000000-0000-4000-8000-{index:012d}",
                                    "encryption": "none",
                                    "flow": "",
                                    "level": 0,
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "tcpSettings": {"header": {"type": "none"}},
                    "sockopt": {"dialerProxy": "legacy-vless-transport"},
                },
                "mux": {"enabled": False, "concurrency": -1},
            },
            {
                "tag": "legacy-vless-transport",
                "protocol": "freedom",
                "settings": {"redirect": redirect},
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "blocked", "protocol": "blackhole", "settings": {}},
        ],
    }


def template_fixture():
    return {
        "outbounds": [
            {"protocol": "freedom", "settings": {}, "tag": "direct"},
            {"protocol": "blackhole", "settings": {}, "tag": "blocked"},
            {"protocol": "freedom", "settings": {}, "tag": "custom-egress"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"inboundTag": ["api"], "outboundTag": "api", "type": "field"},
                {"ip": ["geoip:private"], "outboundTag": "blocked", "type": "field"},
                {"outboundTag": "blocked", "protocol": ["bittorrent"], "type": "field"},
                {"domain": ["domain:example.org"], "outboundTag": "direct", "type": "field"},
                {"outboundTag": "direct", "type": "field"},
            ],
        },
    }


def varint(value):
    encoded = bytearray()
    while value > 0x7F:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def bytes_field(number, value):
    return varint((number << 3) | 2) + varint(len(value)) + value


class FeedValidationTests(unittest.TestCase):
    def test_extracts_more_than_five_whitelisted_vless_outbounds(self):
        payload = {"outbounds": [endpoint(i) for i in range(1, 9)]}
        result = installer.parse_feed(json.dumps(payload).encode())

        self.assertEqual(
            [item["tag"] for item in result],
            [f"ads-egress-{i}" for i in range(1, 9)],
        )
        self.assertTrue(all(item["protocol"] == "vless" for item in result))
        self.assertNotIn("untrusted-1", json.dumps(result))
        self.assertNotIn("inbounds", json.dumps(result))
        self.assertNotIn("routing", json.dumps(result))

    def test_builds_exact_full_config_feed_with_safe_dialer_dependency(self):
        built = installer.parse_feed(
            json.dumps([legacy_config(index) for index in range(1, 6)]).encode()
        )

        self.assertEqual(len(built), 10)
        transports = [item for item in built if item["tag"].startswith("ads-transport-")]
        proxies = [item for item in built if item["tag"].startswith("ads-egress-")]
        self.assertEqual(len(transports), 5)
        self.assertEqual(len(proxies), 5)
        self.assertTrue(
            all(
                item["settings"] == {"redirect": "82.110.230.225:27774"}
                for item in transports
            )
        )
        for index, outbound in enumerate(proxies, start=1):
            self.assertEqual(
                outbound["streamSettings"]["sockopt"]["dialerProxy"],
                f"ads-transport-{index}",
            )
            self.assertEqual(outbound["streamSettings"]["security"], "none")
        serialized = json.dumps(built)
        for ignored in ("untrusted-inbound", '"routing"', '"log"', '"mux"', '"tag": "direct"', '"tag": "blocked"'):
            self.assertNotIn(ignored, serialized)

    def test_full_config_accepts_only_disabled_vless_mux_metadata(self):
        payload = [legacy_config(index) for index in range(1, 6)]
        parsed = installer.parse_feed(json.dumps(payload).encode())
        self.assertNotIn('"mux"', json.dumps(parsed))

        for invalid_mux in (
            {"enabled": True, "concurrency": -1},
            {"enabled": False, "concurrency": 0},
            {"enabled": False, "concurrency": -1, "xudpConcurrency": 1},
        ):
            invalid = [legacy_config(index) for index in range(1, 6)]
            invalid[0]["outbounds"][0]["mux"] = invalid_mux
            with self.subTest(mux=invalid_mux), self.assertRaisesRegex(
                installer.ConfigError, "unsupported VLESS mux settings"
            ):
                installer.parse_feed(json.dumps(invalid).encode())

    def test_full_config_feed_rejects_redirect_variation_and_private_targets(self):
        payload = [legacy_config(index) for index in range(1, 6)]
        payload[4]["outbounds"][1]["settings"]["redirect"] = "9.9.9.9:443"
        with self.assertRaisesRegex(installer.ConfigError, "one consistent IPv4:port"):
            installer.parse_feed(json.dumps(payload).encode())

        payload = [legacy_config(index) for index in range(1, 6)]
        payload[0]["outbounds"][1]["settings"]["redirect"] = "127.0.0.1:443"
        with self.assertRaisesRegex(installer.ConfigError, "public IPv4"):
            installer.parse_feed(json.dumps(payload).encode())

        payload = [legacy_config(index) for index in range(1, 6)]
        payload[0]["outbounds"][1]["settings"]["redirect"] = "8.8.8.8:65536"
        with self.assertRaisesRegex(installer.ConfigError, "public IPv4"):
            installer.parse_feed(json.dumps(payload).encode())

    def test_full_config_feed_rejects_wrong_dialer_and_duplicate_dependency(self):
        payload = [legacy_config(index) for index in range(1, 6)]
        payload[0]["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"] = "other"
        with self.assertRaisesRegex(installer.ConfigError, "unexpected dialer"):
            installer.parse_feed(json.dumps(payload).encode())

        payload = [legacy_config(index) for index in range(1, 6)]
        payload[0]["outbounds"].append(
            {
                "tag": "legacy-vless-transport",
                "protocol": "freedom",
                "settings": {"redirect": "82.110.230.225:27774"},
            }
        )
        with self.assertRaisesRegex(installer.ConfigError, "duplicate outbound tags"):
            installer.parse_feed(json.dumps(payload).encode())

    def test_accepts_any_positive_count_and_rejects_empty_or_unknown_entries(self):
        for count in (1, 2, 4, 5, 6, 25):
            with self.subTest(count=count):
                result = installer.parse_feed(
                    json.dumps({"outbounds": [endpoint(i) for i in range(1, count + 1)]}).encode()
                )
                self.assertEqual(len(result), count)
        with self.assertRaisesRegex(installer.ConfigError, "at least one"):
            installer.parse_feed(b'{"outbounds":[]}')
        with self.assertRaisesRegex(installer.ConfigError, "unsupported outbound protocol"):
            installer.parse_feed(b'[{"protocol":"unknown","settings":{}}]')

    def test_supports_mixed_safe_proxy_outbound_protocols(self):
        vmess = {
            "protocol": "vmess",
            "settings": {"vnext": [{
                "address": "vmess.example.net", "port": 443,
                "users": [{"id": "00000000-0000-4000-8000-000000000101",
                           "alterId": 0, "security": "auto"}],
            }]},
        }
        trojan = {
            "protocol": "trojan",
            "settings": {"servers": [{
                "address": "trojan.example.net", "port": 443, "password": "secret-test",
            }]},
            "streamSettings": {"network": "tcp", "security": "tls"},
        }
        shadowsocks = {
            "protocol": "shadowsocks",
            "settings": {"servers": [{
                "address": "ss.example.net", "port": 443,
                "method": "aes-256-gcm", "password": "secret-test",
            }]},
        }
        socks = {
            "protocol": "socks",
            "settings": {"servers": [{
                "address": "socks.example.net", "port": 1080,
                "users": [{"user": "test", "pass": "secret-test"}],
            }]},
        }
        http_proxy = {
            "protocol": "http",
            "settings": {"servers": [{
                "address": "http.example.net", "port": 8080,
            }]},
        }
        result = installer.parse_feed(json.dumps([
            endpoint(1), vmess, trojan, shadowsocks, socks, http_proxy,
        ]).encode())

        self.assertEqual(
            [item["protocol"] for item in result],
            ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"],
        )
        self.assertEqual([item["tag"] for item in result], [f"ads-egress-{i}" for i in range(1, 7)])
        self.assertEqual(
            result[2]["settings"]["servers"][0]["password"], "secret-test"
        )
        self.assertEqual(
            result[4]["settings"]["servers"][0]["users"][0]["pass"], "secret-test"
        )

    def test_rejects_unsupported_or_malformed_mixed_outbounds(self):
        for payload in (
            [{"protocol": "vmess", "settings": {"vnext": []}}],
            [{"protocol": "trojan", "settings": {"servers": []}}],
            [{"protocol": "shadowsocks", "settings": {"servers": [{
                "address": "ss.example.net", "port": 443,
                "method": "unsupported", "password": "secret",
            }]}}],
        ):
            with self.subTest(payload=payload), self.assertRaises(installer.ConfigError):
                installer.parse_feed(json.dumps(payload).encode())

    def test_rejects_duplicate_json_keys(self):
        with self.assertRaisesRegex(installer.ConfigError, "duplicate object keys"):
            installer.parse_feed(b'{"outbounds":[],"outbounds":[]}')

    def test_rejects_invalid_endpoint_and_dependency_fields(self):
        for item, message in (
            (endpoint(1, proxySettings={"tag": "dialer"}), "proxy dependency"),
            (endpoint(1, streamSettings={"network": "tcp", "sockopt": {"dialerProxy": "x"}}), "dialer"),
            (endpoint(1, streamSettings={"network": "quic"}), "transport"),
        ):
            payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
            payload["outbounds"][0] = item
            with self.subTest(message=message), self.assertRaisesRegex(installer.ConfigError, message):
                installer.parse_feed(json.dumps(payload).encode())

    def test_rejects_invalid_uuid_and_insecure_tls(self):
        payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
        payload["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = "not-a-uuid"
        with self.assertRaisesRegex(installer.ConfigError, "UUID"):
            installer.parse_feed(json.dumps(payload).encode())

        payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
        payload["outbounds"][0]["streamSettings"]["tlsSettings"] = {"allowInsecure": True}
        with self.assertRaisesRegex(installer.ConfigError, "allowInsecure"):
            installer.parse_feed(json.dumps(payload).encode())

    def test_builds_supported_websocket_and_reality_fields_without_raw_merge(self):
        payload = {"outbounds": [endpoint(i) for i in range(1, 6)]}
        payload["outbounds"][0]["streamSettings"] = {
            "network": "ws",
            "security": "reality",
            "wsSettings": {"path": "/ads", "headers": {"Host": "ws.example.net"}},
            "realitySettings": {
                "serverName": "sni.example.net",
                "fingerprint": "chrome",
                "publicKey": "A" * 43,
                "shortId": "a1b2",
                "spiderX": "/",
                "show": True,
            },
        }
        built = installer.parse_feed(json.dumps(payload).encode())[0]
        self.assertEqual(built["streamSettings"]["wsSettings"]["path"], "/ads")
        self.assertNotIn("show", json.dumps(built))
        self.assertNotIn("sockopt", json.dumps(built))


class FeedPromptTests(unittest.TestCase):
    def test_feed_prompt_flushes_instructions_before_hidden_tty_input(self):
        class FakeTerminal:
            def __init__(self):
                self.output = ""
                self.flushed = False

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def write(self, text):
                self.output += text

            def flush(self):
                self.flushed = True

        terminal = FakeTerminal()
        path = Path("/etc/x-ui/ads-feed.url")

        def read_hidden_url(prompt, stream):
            self.assertIs(stream, terminal)
            self.assertTrue(terminal.flushed)
            self.assertIn("press Enter", terminal.output)
            self.assertIn("remain hidden", terminal.output)
            self.assertIn("(hidden)", prompt)
            return "  https://feed.example/feed.json  "

        with (
            mock.patch("builtins.open", return_value=terminal) as open_tty,
            mock.patch.object(
                installer.getpass, "getpass", side_effect=read_hidden_url
            ),
            mock.patch.object(installer, "save_feed_url") as save_feed_url,
        ):
            installer.prompt_feed(path)

        open_tty.assert_called_once_with("/dev/tty", "r+", encoding="utf-8")
        save_feed_url.assert_called_once_with(
            path, "https://feed.example/feed.json"
        )

    def test_feed_prompt_rejects_non_tty_input(self):
        class NonTerminalInput:
            def isatty(self):
                return False

        with (
            mock.patch("builtins.open", side_effect=OSError),
            mock.patch.object(installer.sys, "stdin", NonTerminalInput()),
        ):
            with self.assertRaisesRegex(
                installer.ConfigError, "interactive SSH session with a PTY"
            ):
                installer.prompt_feed(Path("/etc/x-ui/ads-feed.url"))

    def test_feed_prompt_hides_input_from_interactive_stdin_when_dev_tty_is_absent(self):
        test_case = self

        class TerminalInput:
            def isatty(self):
                return True

            def fileno(self):
                return 7

            def readline(self, limit):
                test_case.assertEqual(limit, 4098)
                test_case.assertEqual(
                    settings_applied[-1][1][3] & termios.ECHO, 0
                )
                test_case.assertIn("press Enter", prompt_output.getvalue())
                return "  https://feed.example/feed.json  \n"

        termios = mock.Mock()
        termios.ECHO = 0x08
        termios.TCSANOW = 0
        termios.TCSADRAIN = 1
        original_settings = [0, 0, 0, termios.ECHO, 0, 0, []]
        termios.tcgetattr.return_value = original_settings[:]
        settings_applied = []
        termios.tcsetattr.side_effect = (
            lambda fd, when, settings: settings_applied.append((when, settings[:]))
        )
        prompt_output = io.StringIO()
        path = Path("/etc/x-ui/ads-feed.url")

        with (
            mock.patch("builtins.open", side_effect=OSError),
            mock.patch.dict("sys.modules", {"termios": termios}),
            mock.patch.object(installer.sys, "stdin", TerminalInput()),
            mock.patch.object(installer.sys, "stderr", prompt_output),
            mock.patch.object(installer, "save_feed_url") as save_feed_url,
        ):
            installer.prompt_feed(path)

        self.assertEqual(settings_applied[0][1][3] & termios.ECHO, 0)
        self.assertEqual(settings_applied[1][1], original_settings)
        save_feed_url.assert_called_once_with(path, "https://feed.example/feed.json")

    def test_feed_prompt_rejects_empty_and_invalid_urls_without_saving(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "feed.url"
            for value, error in (
                ("", "feed URL is required"),
                ("http://feed.example/feed.json", "Use an HTTPS feed URL"),
            ):
                with self.subTest(value=value):
                    terminal = io.StringIO()
                    with (
                        mock.patch("builtins.open", return_value=terminal),
                        mock.patch.object(
                            installer.getpass, "getpass", return_value=value
                        ),
                        self.assertRaisesRegex(installer.ConfigError, error),
                    ):
                        installer.prompt_feed(path)
                    self.assertFalse(path.exists())


class FeedCatalogTests(unittest.TestCase):
    def test_empty_catalog_can_be_initialized_and_counted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ads-feeds.json"
            installer.initialize_empty_feed_catalog(path)
            self.assertEqual(installer.read_feed_catalog(path), [])

            result = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parents[1] / "scripts" / "xray_ads.py"),
                    "feed-count",
                    "--catalog",
                    str(path),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "0")
            with self.assertRaisesRegex(installer.ConfigError, "already exists"):
                installer.initialize_empty_feed_catalog(path)

    def test_feeds_are_independently_added_replaced_removed_and_redacted(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ads-feeds.json"
            urls = [
                "https://one.example.net/feed.json",
                "https://two.example.net/private-feed?token=secret",
                "https://three.example.net/config.json",
            ]
            with (
                mock.patch.object(installer, "validate_feed_url", side_effect=lambda value, **_: value),
                mock.patch.object(installer, "_validate_feed_payload"),
            ):
                first = installer.add_feed_to_catalog(path, urls[0])
                second = installer.add_feed_to_catalog(path, urls[1])
                third = installer.add_feed_to_catalog(path, urls[2])
                self.assertEqual(
                    [item["id"] for item in installer.read_feed_catalog(path)],
                    [first["id"], second["id"], third["id"]],
                )
                installer.replace_feed_in_catalog(path, second["id"], urls[0])
                remaining = installer.remove_feed_from_catalog(path, first["id"])

            self.assertEqual([item["id"] for item in remaining], [second["id"], third["id"]])
            self.assertEqual(
                [item["url"] for item in installer.read_feed_catalog(path)],
                [urls[0], urls[2]],
            )
            redacted = json.dumps(installer.redacted_feed_list(installer.read_feed_catalog(path)))
            for url in urls:
                self.assertNotIn(url, redacted)
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_invalid_feed_is_rejected_before_catalog_write(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ads-feeds.json"
            with (
                mock.patch.object(installer, "validate_feed_url", return_value="https://feed.example/feed"),
                mock.patch.object(
                    installer, "_validate_feed_payload",
                    side_effect=installer.ConfigError("The feed contains an unsupported outbound protocol."),
                ),
            ):
                with self.assertRaisesRegex(installer.ConfigError, "unsupported outbound"):
                    installer.add_feed_to_catalog(path, "https://feed.example/feed")
            self.assertFalse(path.exists())

    def test_catalog_persistence_failure_preserves_existing_feeds(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "ads-feeds.json"
            initial = [{"id": "0123456789abcdef", "url": "https://feed.example/old"}]
            installer.write_feed_catalog(path, initial)
            old_bytes = path.read_bytes()
            with (
                mock.patch.object(installer, "validate_feed_url", side_effect=lambda value, **_: value),
                mock.patch.object(installer, "_validate_feed_payload"),
                mock.patch.object(installer, "_private_write", side_effect=OSError("disk full")),
            ):
                with self.assertRaises(OSError):
                    installer.replace_feed_in_catalog(
                        path, initial[0]["id"], "https://feed.example/new"
                    )
            self.assertEqual(path.read_bytes(), old_bytes)

    def test_multiple_namespaced_feeds_keep_unique_tags_and_legacy_dependencies(self):
        first = installer._namespace_feed_endpoints(
            "0123456789abcdef",
            installer.parse_feed(json.dumps({"outbounds": [endpoint(i) for i in range(1, 8)]}).encode()),
        )
        second = installer._namespace_feed_endpoints(
            "fedcba9876543210",
            installer.parse_feed(json.dumps([legacy_config(1)]).encode()),
        )
        combined = first + second
        tags = [item["tag"] for item in combined]
        self.assertEqual(len(tags), len(set(tags)))
        self.assertEqual(len([tag for tag in tags if tag.startswith("ads-egress-")]), 8)
        proxy = next(item for item in combined if item.get("protocol") == "vless" and
                     item.get("streamSettings", {}).get("sockopt"))
        transport = next(item for item in combined if item.get("tag") == proxy["streamSettings"]["sockopt"]["dialerProxy"])
        self.assertEqual(transport["protocol"], "freedom")

    def test_empty_feed_set_removes_ads_balancer_and_route(self):
        result = installer.prepare_template(template_fixture(), [])
        self.assertFalse(any(item.get("tag") == installer.BALANCER_TAG for item in result["routing"].get("balancers", [])))
        self.assertFalse(any(rule.get("balancerTag") == installer.BALANCER_TAG for rule in result["routing"]["rules"]))


class FeedRefreshTests(unittest.TestCase):
    def test_feed_requests_bypass_caches_and_each_refresh_reads_current_content(self):
        class FakeResponse:
            status = 200

            def __init__(self, payload):
                self.payload = payload

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def geturl(self):
                return "https://feed.example.net/current.json"

            def read(self, size):
                return self.payload

        opener = mock.Mock()
        opener.open.side_effect = [
            FakeResponse(b"first feed"),
            FakeResponse(b"updated feed"),
        ]
        with (
            mock.patch.object(
                installer.urllib.request, "build_opener", return_value=opener
            ),
            mock.patch.object(installer.ssl, "create_default_context"),
        ):
            self.assertEqual(
                installer._read_url("https://feed.example.net/current.json", 1024),
                b"first feed",
            )
            self.assertEqual(
                installer._read_url("https://feed.example.net/current.json", 1024),
                b"updated feed",
            )

        self.assertEqual(opener.open.call_count, 2)
        for call in opener.open.call_args_list:
            request = call.args[0]
            headers = {
                name.lower(): value for name, value in request.header_items()
            }
            self.assertEqual(
                headers["cache-control"], "no-cache, no-store, max-age=0"
            )
            self.assertEqual(headers["pragma"], "no-cache")
            self.assertEqual(headers["expires"], "0")
            self.assertNotIn("if-none-match", headers)
            self.assertNotIn("if-modified-since", headers)

    def test_each_prepare_replaces_managed_outbounds_from_the_latest_feed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db = root / "x-ui.db"
            url_file = root / "feed-url"
            url_file.write_text(
                "https://feed.example.net/current.json\n", encoding="utf-8"
            )
            url_file.chmod(0o600)
            template = template_fixture()
            template["outbounds"].extend(
                [
                    {
                        "tag": f"ads-egress-{index}",
                        "protocol": "blackhole",
                        "settings": {},
                    }
                    for index in range(1, 6)
                ]
            )
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                """
            )
            connection.execute(
                "INSERT INTO settings VALUES ('xrayTemplateConfig', ?)",
                (json.dumps(template),),
            )
            connection.commit()
            connection.close()

            old_feed = feed_doc()
            new_feed = feed_doc()
            for index in range(5):
                old_feed["outbounds"][index]["settings"]["vnext"][0][
                    "address"
                ] = f"old-{index}.example.net"
                new_feed["outbounds"][index]["settings"]["vnext"][0][
                    "address"
                ] = f"new-{index}.example.net"
            with (
                mock.patch.object(
                    installer.socket,
                    "getaddrinfo",
                    return_value=[
                        (None, None, None, None, ("93.184.216.34", 443))
                    ],
                ),
                mock.patch.object(
                    installer,
                    "_read_url",
                    side_effect=[
                        json.dumps(old_feed).encode(),
                        json.dumps(new_feed).encode(),
                    ],
                ) as fetch,
            ):
                for index in range(2):
                    installer.prepare_from_url_file(
                        db,
                        url_file,
                        root / f"candidate-{index}.json",
                        root / f"feed-{index}.json",
                    )

            self.assertEqual(fetch.call_count, 2)
            candidate = json.loads(
                (root / "candidate-1.json").read_text(encoding="utf-8")
            )
            ads = [
                outbound
                for outbound in candidate["outbounds"]
                if outbound.get("tag", "").startswith("ads-egress-")
            ]
            self.assertEqual(len(ads), 5)
            self.assertEqual(
                [item["settings"]["vnext"][0]["address"] for item in ads],
                [f"new-{index}.example.net" for index in range(5)],
            )
            self.assertFalse(any("old-" in json.dumps(item) for item in ads))
            self.assertIn(
                {"protocol": "freedom", "settings": {}, "tag": "custom-egress"},
                candidate["outbounds"],
            )


class RoutingTests(unittest.TestCase):
    def test_routes_only_ads_to_balancer_and_preserves_guards_and_direct_fallback(self):
        result = installer.prepare_template(template_fixture(), installer.parse_feed(json.dumps(feed_doc()).encode()))
        rules = result["routing"]["rules"]
        private_index = next(i for i, item in enumerate(rules) if item.get("ip") == ["geoip:private"])
        torrent_index = next(i for i, item in enumerate(rules) if item.get("protocol") == ["bittorrent"])
        social_index = next(
            i
            for i, item in enumerate(rules)
            if item.get("domain")
            == ["ext:ads_geosite.dat:CATEGORY-SOCIAL-MEDIA-NON-CN"]
        )
        ads_index = next(
            i for i, item in enumerate(rules)
            if any("CATEGORY-ADS-ALL" in value for value in item.get("domain", []))
        )
        example_index = rules.index(
            {"domain": ["domain:example.org"], "outboundTag": "direct", "type": "field"}
        )

        self.assertLess(private_index, social_index)
        self.assertLess(torrent_index, social_index)
        self.assertLess(social_index, ads_index)
        self.assertLess(ads_index, example_index)
        self.assertEqual(result["routing"]["finalTag"], "direct")
        self.assertFalse(any(not installer._has_match(item) for item in rules))
        self.assertEqual(rules[ads_index]["balancerTag"], installer.BALANCER_TAG)
        self.assertTrue(
            all(
                any(
                    rule.get("domain")
                    == [f"ext:ads_geosite.dat:{category}"]
                    and rule.get("outboundTag") == "blocked"
                    for rule in rules
                )
                for category in (
                    *installer.SOCIAL_GEOSITE_CATEGORIES,
                    installer.TELEGRAM_GEOSITE_CATEGORY,
                )
            )
        )
        self.assertEqual(result["routing"]["balancers"][0]["selector"], ["ads-egress-"])
        self.assertEqual(result["routing"]["balancers"][0]["strategy"], {"type": "random"})
        self.assertEqual(result["outbounds"][0]["tag"], "direct")
        self.assertEqual(len([item for item in result["outbounds"] if item.get("protocol") == "vless"]), 5)
        self.assertEqual(result["outbounds"][2]["tag"], "custom-egress")

    def test_full_config_dependency_chain_keeps_ads_only_routing(self):
        endpoints = installer.parse_feed(
            json.dumps([legacy_config(index) for index in range(1, 6)]).encode()
        )
        candidate = installer.prepare_template(template_fixture(), endpoints)
        by_tag = {item["tag"]: item for item in candidate["outbounds"] if "tag" in item}
        vless_outbounds = [
            item for item in candidate["outbounds"] if item.get("protocol") == "vless"
        ]
        transport_outbounds = [
            item
            for item in candidate["outbounds"]
            if item.get("tag", "").startswith("ads-transport-")
        ]
        ads_rule = next(
            rule
            for rule in candidate["routing"]["rules"]
            if any("CATEGORY-ADS-ALL" in domain for domain in rule.get("domain", []))
        )

        self.assertEqual(len(vless_outbounds), 5)
        self.assertEqual(len(transport_outbounds), 5)
        self.assertTrue(
            all(
                by_tag[item["streamSettings"]["sockopt"]["dialerProxy"]]["protocol"]
                == "freedom"
                for item in vless_outbounds
            )
        )
        self.assertEqual(ads_rule["balancerTag"], installer.BALANCER_TAG)
        self.assertEqual(candidate["routing"]["finalTag"], "direct")

    @unittest.skipUnless(
        os.environ.get("FRAGMENT_ADS_XRAY_BIN")
        and os.environ.get("FRAGMENT_ADS_XRAY_DATA_DIR"),
        "set FRAGMENT_ADS_XRAY_BIN and FRAGMENT_ADS_XRAY_DATA_DIR for official Xray validation",
    )
    def test_full_config_candidate_passes_official_xray_run_test(self):
        xray_bin = Path(os.environ["FRAGMENT_ADS_XRAY_BIN"])
        data_dir = Path(os.environ["FRAGMENT_ADS_XRAY_DATA_DIR"])
        endpoints = installer.parse_feed(
            json.dumps([legacy_config(index) for index in range(1, 6)]).encode()
        )
        template = template_fixture()
        template["outbounds"].append(
            {"protocol": "freedom", "settings": {}, "tag": "api"}
        )
        candidate = installer.prepare_template(template, endpoints)

        with tempfile.TemporaryDirectory() as temp_dir:
            config_dir = Path(temp_dir)
            for name in (
                "geoip.dat",
                "geosite.dat",
                "ads_geosite.dat",
                "ads_geoip.dat",
            ):
                source = data_dir / name
                self.assertTrue(source.is_file(), f"missing Xray test data: {name}")
                copyfile(source, config_dir / name)
            staged_xray = config_dir / xray_bin.name
            copyfile(xray_bin, staged_xray)
            config_path = config_dir / "config.json"
            config_path.write_text(json.dumps(candidate), encoding="utf-8")
            result = subprocess.run(
                [str(staged_xray), "run", "-test", "-config", str(config_path)],
                cwd=config_dir,
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        default_template = json.loads(
            (Path(__file__).resolve().parents[1]
             / "assets"
             / "sanaei-v3.4.2-xray-template.json").read_text(encoding="utf-8")
        )
        default_candidate = installer.prepare_template(default_template, endpoints)
        with tempfile.TemporaryDirectory() as temp_dir:
            config_dir = Path(temp_dir)
            for name in (
                "geoip.dat",
                "geosite.dat",
                "ads_geosite.dat",
                "ads_geoip.dat",
            ):
                copyfile(data_dir / name, config_dir / name)
            staged_xray = config_dir / xray_bin.name
            copyfile(xray_bin, staged_xray)
            config_path = config_dir / "config.json"
            config_path.write_text(json.dumps(default_candidate), encoding="utf-8")
            result = subprocess.run(
                [str(staged_xray), "run", "-test", "-config", str(config_path)],
                cwd=config_dir,
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_policy_is_idempotent_and_preserves_non_ads_routes(self):
        first = installer.prepare_template(template_fixture(), installer.parse_feed(json.dumps(feed_doc()).encode()))
        second = installer.prepare_template(copy.deepcopy(first), installer.parse_feed(json.dumps(feed_doc()).encode()))
        self.assertEqual(first, second)
        self.assertEqual(
            sum(
                1 for item in second["routing"]["rules"]
                if any("CATEGORY-ADS-ALL" in value for value in item.get("domain", []))
            ),
            1,
        )
        self.assertIn(
            {"domain": ["domain:example.org"], "outboundTag": "direct", "type": "field"},
            second["routing"]["rules"],
        )

    def test_refuses_missing_protection_or_non_direct_default(self):
        broken = template_fixture()
        broken["routing"]["rules"] = broken["routing"]["rules"][:1]
        with self.assertRaisesRegex(installer.ConfigError, "private-IP or BitTorrent"):
            installer.prepare_template(broken, installer.parse_feed(json.dumps(feed_doc()).encode()))

        broken = template_fixture()
        broken["routing"]["rules"][-1]["outboundTag"] = "custom-egress"
        with self.assertRaisesRegex(installer.ConfigError, "default route is not direct"):
            installer.prepare_template(broken, installer.parse_feed(json.dumps(feed_doc()).encode()))

        broken = template_fixture()
        broken["routing"]["finalTag"] = "custom-egress"
        with self.assertRaisesRegex(installer.ConfigError, "finalTag is not direct"):
            installer.prepare_template(broken, installer.parse_feed(json.dumps(feed_doc()).encode()))

    def test_preserves_existing_block_tag(self):
        template = template_fixture()
        template["outbounds"][1]["tag"] = "block"
        for rule in template["routing"]["rules"]:
            if rule.get("outboundTag") == "blocked":
                rule["outboundTag"] = "block"
        result = installer.prepare_template(template, installer.parse_feed(json.dumps(feed_doc()).encode()))
        self.assertTrue(
            any(
                rule.get("outboundTag") == "block"
                and any(
                    value.endswith(":CATEGORY-SOCIAL-MEDIA-NON-CN")
                    for value in rule.get("domain", [])
                )
                for rule in result["routing"]["rules"]
            )
        )

    def test_replaces_legacy_proxy_ads_and_geodata_routes(self):
        template = template_fixture()
        template["outbounds"].append(
            {
                "tag": "ads-proxy",
                "protocol": "socks",
                "settings": {"servers": [{"address": "old-proxy.invalid", "port": 1080}]},
            }
        )
        template["routing"]["rules"].insert(
            -1,
            {
                "type": "field",
                "domain": ["ext:ads_geosite.dat:CATEGORY-ADS-ALL"],
                "outboundTag": "ads-proxy",
            },
        )
        template["routing"]["rules"].insert(
            -1,
            {
                "type": "field",
                "ip": ["ext:telegram_geoip.dat:telegram"],
                "outboundTag": "blocked",
            },
        )
        result = installer.prepare_template(template, installer.parse_feed(json.dumps(feed_doc()).encode()))
        serialized = json.dumps(result)
        self.assertNotIn("ads-proxy", serialized)
        self.assertNotIn("telegram_geoip.dat", serialized)
        self.assertNotIn("old-proxy.invalid", serialized)


class StorageAndDatabaseTests(unittest.TestCase):
    def test_one_command_bootstrap_extracts_only_safe_source_archive_files(self):
        root = Path(__file__).resolve().parents[1]
        script = (root / "bootstrap.sh").read_text(encoding="utf-8")
        prefix = 'python3 - "${ARCHIVE}" "${STAGE_DIR}" <<\'PY\'\n'
        start = script.index(prefix) + len(prefix)
        end = script.index("\nPY\n", start)
        extractor = script[start:end]

        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            archive_path = temp / "source.tar.gz"
            destination = temp / "source"
            destination.mkdir()
            with tarfile.open(archive_path, "w:gz") as archive:
                payload = b"#!/usr/bin/env bash\nprintf installed\n"
                member = tarfile.TarInfo("Fragment_Ads-fixture/install.sh")
                member.mode = 0o755
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            result = subprocess.run(
                [sys.executable, "-c", extractor, str(archive_path), str(destination)],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            extracted = destination / "install.sh"
            self.assertEqual(extracted.read_bytes(), payload)
            if os.name == "posix":
                self.assertEqual(extracted.stat().st_mode & 0o777, 0o755)

            unsafe_archive = temp / "unsafe.tar.gz"
            with tarfile.open(unsafe_archive, "w:gz") as archive:
                payload = b"outside"
                member = tarfile.TarInfo("Fragment_Ads-fixture/../../escape")
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            unsafe_destination = temp / "unsafe"
            unsafe_destination.mkdir()
            rejected = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    extractor,
                    str(unsafe_archive),
                    str(unsafe_destination),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("unsafe path", rejected.stderr)
            self.assertFalse((temp / "escape").exists())

    def test_one_command_bootstrap_and_readme_target_this_branch(self):
        root = Path(__file__).resolve().parents[1]
        bootstrap = (root / "bootstrap.sh").read_text(encoding="utf-8")
        readme = (root / "README.md").read_text(encoding="utf-8")
        build_script = (root / "scripts" / "build-panel.sh").read_text(encoding="utf-8")
        self.assertIn(
            "https://raw.githubusercontent.com/ghobadimostafa313/Orhan-Splash-Configs/"
            "main/bootstrap.sh' \\",
            readme,
        )
        self.assertIn('sudo bash "$bootstrap"', readme)
        self.assertIn("trap 'rm -f \"$bootstrap\"' EXIT", readme)
        self.assertNotIn("bootstrap.sh | sudo bash", readme)
        self.assertIn("URL feed نمی‌پرسد", readme)
        self.assertNotIn("URL HTTPS و فشردن Enter", readme)
        self.assertIn("--remove-installation", readme)
        self.assertIn(
            'ARCHIVE_URL="https://codeload.github.com/ghobadimostafa313/Orhan-Splash-Configs/tar.gz/${SOURCE_REF}"',
            bootstrap,
        )
        self.assertIn('SOURCE_REF="main"', bootstrap)
        self.assertIn("apt-get install -y --no-install-recommends", bootstrap)
        self.assertIn(
            "bootstrap_packages+=(git golang-go nodejs npm build-essential)",
            bootstrap,
        )
        self.assertIn("scripts/remove-installation.sh", bootstrap)
        self.assertIn("scripts/build-panel.sh", bootstrap)
        self.assertIn("scripts/compat-typescript-loader.mjs", bootstrap)
        self.assertIn("scripts/ensure-npm.sh", bootstrap)
        self.assertIn("scripts/patch-panel-api-build.py", bootstrap)
        self.assertIn("scripts/install-panel-patch.sh", bootstrap)
        self.assertIn('bash "${STAGE_DIR}/install.sh"', bootstrap)
        self.assertLess(
            bootstrap.index('bash "${STAGE_DIR}/scripts/ensure-npm.sh"'),
            bootstrap.index('bash "${STAGE_DIR}/scripts/build-panel.sh"'),
        )
        self.assertNotIn("prompt-feed", (root / "install.sh").read_text(encoding="utf-8"))
        self.assertIn("scripts/build-panel.sh", readme)
        self.assertIn("npm `10+`", readme)
        self.assertIn('scripts/ensure-npm.sh" --check', build_script)
        patcher = build_script.index("scripts/patch-panel-api-build.py")
        npm_ci = build_script.index("npm ci --no-audit --no-fund")
        self.assertLess(patcher, npm_ci)

    def test_removal_script_requires_confirmation_and_verified_backup_before_deletion(self):
        root = Path(__file__).resolve().parents[1]
        script = (root / "scripts" / "remove-installation.sh").read_text(
            encoding="utf-8"
        )
        confirm = script.index('[[ "${confirmation}" == REMOVE-SANAEI-AND-FEEDS ]]')
        archive = script.index('tar -C / -cpf "${BACKUP_DIR}/server-files.tar"')
        checksum = script.index('sha256sum --check "${BACKUP_DIR}/server-files.tar.sha256"')
        compare = script.index('tar -C / -df "${BACKUP_DIR}/server-files.tar"')
        first_delete = script.index("rm -rf -- /etc/x-ui")

        self.assertLess(confirm, archive)
        self.assertLess(archive, checksum)
        self.assertLess(checksum, compare)
        self.assertLess(compare, first_delete)
        self.assertIn("A managed application path contains a mount point", script)
        self.assertIn("x-ui.service is not the expected Sanaei unit", script)
        self.assertNotIn('rm -rf -- "${', script)

    def test_pinned_sanaei_default_template_integrity(self):
        source = (
            Path(__file__).resolve().parents[1]
            / "assets"
            / "sanaei-v3.4.2-xray-template.json"
        )
        raw, template = installer._read_default_template(source)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), installer.DEFAULT_TEMPLATE_SHA256)
        self.assertEqual(template["outbounds"][0]["tag"], "direct")

        with tempfile.TemporaryDirectory() as temp_dir:
            tampered = Path(temp_dir) / "template.json"
            tampered.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(installer.ConfigError, "integrity check"):
                installer._read_default_template(tampered)

    def test_missing_template_can_be_backed_up_and_bootstrapped(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db = root / "x-ui.db"
            backup_dir = root / "backups"
            template_backup = root / "template.json"
            fallback = (
                Path(__file__).resolve().parents[1]
                / "assets"
                / "sanaei-v3.4.2-xray-template.json"
            )
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                INSERT INTO settings VALUES ('webPort', '2053');
                """
            )
            connection.commit()
            connection.close()

            with self.assertRaisesRegex(installer.ConfigError, "template backup could not be read"):
                installer.backup_db(db, backup_dir, template_backup)
            backup = installer.backup_db(db, backup_dir, template_backup, fallback)
            self.assertTrue(backup.is_file())
            self.assertEqual(
                json.loads(template_backup.read_text(encoding="utf-8")),
                json.loads(fallback.read_text(encoding="utf-8")),
            )

            candidate_path = root / "candidate.json"
            endpoints = installer.parse_feed(
                json.dumps([legacy_config(index) for index in range(1, 6)]).encode()
            )
            candidate = installer.prepare_template(
                json.loads(fallback.read_text(encoding="utf-8")), endpoints
            )
            candidate_path.write_text(json.dumps(candidate), encoding="utf-8")
            self.assertTrue(installer.template_changed(db, candidate_path, fallback))
            self.assertGreater(
                installer.apply_template(
                    db, candidate_path, fallback, insert_if_missing=True
                ),
                0,
            )

            connection = sqlite3.connect(db)
            stored = connection.execute(
                "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
            ).fetchone()
            other_setting = connection.execute(
                "SELECT value FROM settings WHERE key='webPort'"
            ).fetchone()
            connection.close()
            self.assertEqual(json.loads(stored[0]), candidate)
            self.assertEqual(other_setting[0], "2053")

    def test_missing_template_apply_rolls_back_on_invalid_inbound(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db = root / "x-ui.db"
            fallback = (
                Path(__file__).resolve().parents[1]
                / "assets"
                / "sanaei-v3.4.2-xray-template.json"
            )
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                INSERT INTO settings VALUES ('webPort', '2053');
                INSERT INTO inbounds (sniffing) VALUES ('not-json');
                """
            )
            connection.commit()
            connection.close()
            candidate = installer.prepare_template(
                json.loads(fallback.read_text(encoding="utf-8")),
                installer.parse_feed(
                    json.dumps([legacy_config(index) for index in range(1, 6)]).encode()
                ),
            )
            candidate_path = root / "candidate.json"
            candidate_path.write_text(json.dumps(candidate), encoding="utf-8")

            with self.assertRaisesRegex(installer.ConfigError, "invalid sniffing JSON"):
                installer.apply_template(
                    db, candidate_path, fallback, insert_if_missing=True
                )
            connection = sqlite3.connect(db)
            rows = connection.execute(
                "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
            ).fetchall()
            other_setting = connection.execute(
                "SELECT value FROM settings WHERE key='webPort'"
            ).fetchone()
            connection.close()
            self.assertEqual(rows, [])
            self.assertEqual(other_setting[0], "2053")

    def test_bootstrap_refuses_to_overwrite_a_template_added_concurrently(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            db = root / "x-ui.db"
            fallback = (
                Path(__file__).resolve().parents[1]
                / "assets"
                / "sanaei-v3.4.2-xray-template.json"
            )
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                INSERT INTO settings VALUES ('xrayTemplateConfig', '{"custom":true}');
                """
            )
            connection.commit()
            connection.close()
            candidate_path = root / "candidate.json"
            candidate_path.write_text(
                json.dumps(
                    installer.prepare_template(
                        json.loads(fallback.read_text(encoding="utf-8")),
                        installer.parse_feed(
                            json.dumps(
                                [legacy_config(index) for index in range(1, 6)]
                            ).encode()
                        ),
                    )
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(installer.ConfigError, "appeared during bootstrap"):
                installer.apply_template(
                    db, candidate_path, fallback, insert_if_missing=True
                )
            connection = sqlite3.connect(db)
            stored = connection.execute(
                "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
            ).fetchone()[0]
            connection.close()
            self.assertEqual(stored, '{"custom":true}')

    def test_partial_install_detection_requires_generated_root_only_marker(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            panel = root / "panel"
            (panel / "bin").mkdir(parents=True)
            (panel / "x-ui").write_bytes(b"fixture")
            (panel / "x-ui.sh").write_bytes(b"fixture")
            xray = panel / "bin" / "xray"
            xray.write_bytes(b"fixture")
            db = root / "x-ui.db"
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                """
            )
            connection.commit()
            connection.close()
            unit = root / "x-ui.service"
            unit.write_text(f"[Service]\nExecStart={panel / 'x-ui'}\n", encoding="utf-8")
            credentials = root / "panel-credentials.env"
            credentials.write_text(
                "XUI_USERNAME=0123456789\nXUI_PASSWORD=" + "a" * 32 + "\n",
                encoding="ascii",
            )
            fallback = (
                Path(__file__).resolve().parents[1]
                / "assets"
                / "sanaei-v3.4.2-xray-template.json"
            )

            with (
                mock.patch.object(installer, "check_xray_compatibility"),
                mock.patch.object(installer, "_validate_generated_credentials"),
            ):
                self.assertTrue(
                    installer.inspect_existing(
                        panel,
                        db,
                        unit,
                        xray,
                        allow_missing_template=True,
                        credentials_path=credentials,
                        template_fallback=fallback,
                    )
                )

    def test_feed_url_is_private_and_never_echoed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "url"
            addresses = [(None, None, None, None, ("93.184.216.34", 443))]
            with mock.patch.object(installer.socket, "getaddrinfo", return_value=addresses):
                installer.save_feed_url(path, "https://feed.example.net/path?token=a%2Fb")
                self.assertEqual(installer.read_feed_url(path), "https://feed.example.net/path?token=a%2Fb")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_checksum_requires_matching_named_file(self):
        payload = b"trusted test data"
        digest = hashlib.sha256(payload).hexdigest()
        installer.verify_checksum(payload, f"{digest}  geosite.dat\n".encode(), "geosite.dat")
        for content in (
            f"{'0' * 64}  geosite.dat\n".encode(),
            f"{digest}  geoip.dat\n".encode(),
            b"",
        ):
            with self.subTest(content=content), self.assertRaises(installer.ConfigError):
                installer.verify_checksum(payload, content, "geosite.dat")

    def test_geodata_parser_requires_exact_category_records(self):
        entry = lambda name: bytes_field(1, name.encode()) + bytes_field(2, b"\x0a\x01x")
        categories = (
            "CATEGORY-ADS-ALL",
            *installer.SOCIAL_GEOSITE_CATEGORIES,
            installer.TELEGRAM_GEOSITE_CATEGORY,
        )
        data = b"".join(bytes_field(1, entry(name)) for name in categories)
        self.assertEqual(installer._category_codes(data), set(categories))
        with self.assertRaises(installer.ConfigError):
            installer._category_codes(
                bytes_field(1, entry("TELEGRAM"))
                + bytes_field(1, entry("TELEGRAM"))
            )

    def test_geodata_refresh_accepts_current_case_insensitive_category_names(self):
        entry = lambda name: bytes_field(1, name.encode()) + bytes_field(2, b"\x0a\x01x")
        site_categories = (
            "CATEGORY-ADS-ALL",
            *installer.SOURCE_SOCIAL_GEOSITE_CATEGORIES,
            "TELEGRAM",
        )
        site = b"".join(bytes_field(1, entry(name)) for name in site_categories)
        ip_data = bytes_field(1, entry("TELEGRAM"))
        site_sum = f"{hashlib.sha256(site).hexdigest()}  geosite.dat\n".encode()
        ip_sum = f"{hashlib.sha256(ip_data).hexdigest()}  geoip.dat\n".encode()

        with tempfile.TemporaryDirectory() as temp_dir:
            with mock.patch.object(
                installer,
                "_read_url",
                side_effect=[site, site_sum, ip_data, ip_sum],
            ):
                installer.refresh_geodata(Path(temp_dir))
            normalized_site = (Path(temp_dir) / "ads_geosite.dat").read_bytes()
            normalized_categories = installer._category_codes(normalized_site)
            self.assertIn(
                "CATEGORY-SOCIAL-MEDIA-NON-CN", normalized_categories
            )
            self.assertNotIn(
                "CATEGORY-SOCIAL-MEDIA-!CN", normalized_categories
            )
            self.assertEqual((Path(temp_dir) / "ads_geoip.dat").read_bytes(), ip_data)

    def test_release_extractor_rejects_archive_traversal(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "release.tar.gz"
            destination = root / "stage"
            with tarfile.open(archive, "w:gz") as tar:
                payload = b"unexpected"
                item = tarfile.TarInfo("x-ui/../../escape")
                item.size = len(payload)
                tar.addfile(item, io.BytesIO(payload))
            with self.assertRaisesRegex(installer.ConfigError, "unsafe path"):
                installer.extract_release(archive, destination, "amd64")
            self.assertFalse((root / "escape").exists())

    def test_release_verifier_accepts_github_asset_digest(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "x-ui-linux-amd64.tar.gz"
            payload = b"official release fixture"
            archive.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()

            installer.verify_release_file(
                archive, None, archive.name, f"sha256:{digest}"
            )
            with self.assertRaisesRegex(installer.ConfigError, "digest did not match"):
                installer.verify_release_file(
                    archive, None, archive.name, "0" * 64
                )
            with self.assertRaisesRegex(installer.ConfigError, "digest is invalid"):
                installer.verify_release_file(archive, None, archive.name, "invalid")

    def test_installer_release_digest_jq_filter_with_fixture(self):
        jq_bin = os.environ.get("FRAGMENT_ADS_JQ_BIN") or which("jq")
        if not jq_bin:
            self.skipTest("jq is required to exercise the installer's exact release filter")
        script = (Path(__file__).resolve().parents[1] / "install.sh").read_text(
            encoding="utf-8"
        )
        command_start = script.index('release_digest="$(jq')
        command_end = script.index(' "${release_json}")"', command_start)
        command = script[command_start:command_end]
        filter_start = command.index("'") + 1
        filter_end = command.index("'", filter_start)
        jq_filter = command[filter_start:filter_end]
        archive_name = "x-ui-linux-amd64.tar.gz"
        expected_digest = "a" * 64

        with tempfile.TemporaryDirectory() as temp_dir:
            fixture = Path(temp_dir) / "release.json"
            fixture.write_text(
                json.dumps(
                    {
                        "assets": [
                            {
                                "name": archive_name,
                                "digest": f"sha256:{expected_digest}",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            result = subprocess.run(
                [jq_bin, "-er", "--arg", "name", archive_name, jq_filter, str(fixture)],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), expected_digest)

    def test_installer_creates_empty_catalog_without_prompt_and_reports_credentials(self):
        script = (Path(__file__).resolve().parents[1] / "install.sh").read_text(
            encoding="utf-8"
        )
        panel_started = script.index(
            'systemctl start "${SERVICE}" || die "The newly installed Sanaei service failed to start."'
        )
        empty_catalog = script.index(
            'python3 "${HELPER}" initialize-empty-feed-catalog --output "${FEEDS_FILE}"'
        )
        print_username = script.index(
            'printf \'Panel username: %s\\n\' "${XUI_USERNAME}"'
        )
        print_password = script.index(
            'printf \'Panel password: %s\\n\' "${XUI_PASSWORD}"'
        )

        self.assertLess(panel_started, empty_catalog)
        self.assertLess(empty_catalog, print_username)
        self.assertLess(print_username, print_password)
        self.assertNotIn('prompt-feed --output "${LEGACY_FEED_FILE}"', script)
        self.assertIn("scheduled updates remain disabled until a valid feed is added", script)
        self.assertIn("Existing panel credentials were not changed.", script)

    def test_feed_timer_defaults_to_five_minutes_with_one_second_accuracy(self):
        root = Path(__file__).resolve().parents[1]
        timer = (root / "systemd" / "fragment-ads-feed-update.timer").read_text(
            encoding="utf-8"
        )
        script = (root / "install.sh").read_text(encoding="utf-8")
        timer_helper = (root / "scripts" / "enable-feed-timer.sh").read_text(
            encoding="utf-8"
        )

        timer_settings = [
            line.split("=", maxsplit=1)
            for line in timer.splitlines()
            if line.startswith(("OnCalendar=", "OnBootSec=", "OnActiveSec=", "OnUnitActiveSec=", "AccuracySec="))
        ]
        self.assertEqual(
            timer_settings,
            [
                ["OnActiveSec", "5min"],
                ["OnUnitActiveSec", "5min"],
                ["AccuracySec", "1s"],
            ],
        )
        self.assertNotIn("\\", timer)
        timer_disable = script.index(
            "systemctl disable --now fragment-ads-feed-update.timer"
        )
        feed_sync = script.index(
            "bash /usr/local/sbin/fragment-ads-update-feed"
        )
        timer_enable = script.rindex(
            "/usr/local/sbin/fragment-ads-enable-feed-timer"
        )
        self.assertLess(timer_disable, feed_sync)
        self.assertLess(feed_sync, timer_enable)
        self.assertIn("set -Eeuo pipefail", script)
        self.assertIn("systemctl enable --now", timer_helper)
        self.assertIn('systemctl stop "${TIMER_UNIT}"', timer_helper)
        self.assertIn(
            "systemd fetches and validates every configured feed from the protected catalog",
            timer_helper,
        )
        self.assertIn(
            "A valid changed feed replaces the managed ads outbounds shown in Sanaei /panel/outbound",
            timer_helper,
        )
        self.assertIn(
            "An unchanged feed alone does not trigger a config update or restart",
            timer_helper,
        )
        self.assertIn('systemd-analyze timespan "${DEFAULT_INTERVAL}"', timer_helper)
        self.assertIn("systemctl list-timers --all --no-legend --no-pager", timer_helper)
        self.assertIn("has no scheduled next trigger", timer_helper)

    def test_feed_timer_helper_requires_active_systemd_timer_for_success(self):
        bash = which("bash")
        if not bash:
            self.skipTest("bash is required to exercise the timer helper")

        root = Path(__file__).resolve().parents[1]
        helper = (root / "scripts" / "enable-feed-timer.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('[[ "${EUID}" -eq 0 ]] ', helper)
        helper = helper.replace('[[ "${EUID}" -eq 0 ]]', "[[ 1 -eq 1 ]]")
        helper = helper.replace(
            "[[ -x /usr/local/sbin/fragment-ads-update-feed ]]",
            "[[ 1 -eq 1 ]]",
        )
        helper = helper.replace('[[ -f "${FEED_HELPER}" ]]', "[[ 1 -eq 1 ]]")
        mocks = r"""
systemctl() {
    printf '%s\n' "$*" >>"$MOCK_CALLS"
    case "$1" in
        daemon-reload) [[ "${MOCK_RELOAD_FAIL:-0}" == 0 ]] ;;
        enable)
            [[ "${MOCK_ENABLE_FAIL:-0}" == 0 ]] || return 1
            [[ "${MOCK_ACTIVE:-1}" != 1 ]] || : >"$MOCK_ACTIVE_MARKER"
            return 0
            ;;
        is-active) [[ -f "$MOCK_ACTIVE_MARKER" ]] ;;
        disable)
            rm -f -- "$MOCK_ACTIVE_MARKER"
            return 0
            ;;
        stop)
            [[ "${MOCK_STOP_FAIL:-0}" == 0 ]] || return 1
            rm -f -- "$MOCK_ACTIVE_MARKER"
            ;;
        list-timers)
            [[ "${MOCK_LIST_FAIL:-0}" == 0 ]] || return 1
            list_count=0
            [[ ! -f "$MOCK_LIST_COUNT_FILE" ]] || list_count="$(cat "$MOCK_LIST_COUNT_FILE")"
            list_count=$((list_count + 1))
            printf '%s\n' "$list_count" >"$MOCK_LIST_COUNT_FILE"
            if [[ "${MOCK_TRANSIENT_NEXT:-0}" == 1 && "$list_count" == 1 ]]; then
                printf '%s\n' '- 2min Sat 2026-12-19 07:25:00 +0330 3min fragment-ads-feed-update.timer fragment-ads-feed-update.service'
            else
                printf '%s\n' "${MOCK_TIMER_LISTING}"
            fi
            ;;
        *) return 99 ;;
    esac
}
systemd-analyze() {
    printf '%s\n' "$*" >>"$MOCK_ANALYZE_CALLS"
    [[ "${MOCK_CALENDAR_FAIL:-0}" == 0 ]]
}
python3() { printf '%s\n' "${MOCK_FEED_COUNT:-1}"; }
sleep() { :; }
install() { return 0; }
"""

        def run_helper(
            *,
            enable_fail="0",
            active="1",
            next_trigger="Sat 2026-12-19 07:30:00 +0330",
            calendar_fail="0",
            list_fail="0",
            initially_active="0",
            stop_fail="0",
            feed_count="1",
            transient_next="0",
        ):
            with tempfile.TemporaryDirectory() as temp_dir:
                work = Path(temp_dir)
                script_dir = work / "bin"
                units_dir = work / "systemd"
                script_dir.mkdir()
                units_dir.mkdir()
                for name in (
                    "fragment-ads-feed-update.service",
                    "fragment-ads-feed-update.timer",
                ):
                    (units_dir / name).write_text("", encoding="utf-8")
                runner = script_dir / "enable-feed-timer-test.sh"
                runner.write_text(mocks + helper, encoding="utf-8")
                call_log = work / "systemctl.log"
                active_marker = work / "active"
                env = os.environ.copy()
                env.update(
                    {
                        "MOCK_CALLS": str(call_log),
                        "MOCK_ACTIVE_MARKER": str(active_marker),
                        "MOCK_ENABLE_FAIL": enable_fail,
                        "MOCK_ACTIVE": active,
                        "MOCK_TIMER_LISTING": (
                            f"{next_trigger} 2min "
                            "Sat 2026-12-19 07:25:00 +0330 3min "
                            "fragment-ads-feed-update.timer "
                            "fragment-ads-feed-update.service"
                        ),
                        "MOCK_CALENDAR_FAIL": calendar_fail,
                        "MOCK_LIST_FAIL": list_fail,
                        "MOCK_STOP_FAIL": stop_fail,
                        "MOCK_FEED_COUNT": feed_count,
                        "MOCK_TRANSIENT_NEXT": transient_next,
                        "MOCK_LIST_COUNT_FILE": str(work / "list-count"),
                        "MOCK_ANALYZE_CALLS": str(work / "systemd-analyze.log"),
                    }
                )
                if initially_active == "1":
                    active_marker.write_text("active", encoding="utf-8")
                result = subprocess.run(
                    [bash, str(runner)],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    env=env,
                )
                calls = (
                    call_log.read_text(encoding="utf-8").splitlines()
                    if call_log.exists()
                    else []
                )
                analyze_log = work / "systemd-analyze.log"
                analyze_calls = (
                    analyze_log.read_text(encoding="utf-8").splitlines()
                    if analyze_log.exists()
                    else []
                )
                return result, calls, analyze_calls

        success, success_calls, success_analyze_calls = run_helper()
        self.assertEqual(success.returncode, 0, success.stderr)
        self.assertEqual(
            success_calls,
            [
                "is-active --quiet fragment-ads-feed-update.timer",
                "daemon-reload",
                "enable --now fragment-ads-feed-update.timer",
                "is-active --quiet fragment-ads-feed-update.timer",
                "list-timers --all --no-legend --no-pager fragment-ads-feed-update.timer",
            ],
        )
        self.assertIn(
            "Feed timer is active (every five minutes); next trigger: "
            "Sat 2026-12-19 07:30:00 +0330",
            success.stdout,
        )
        self.assertEqual(success_analyze_calls, ["timespan 5min"])

        transient, transient_calls, _ = run_helper(transient_next="1")
        self.assertEqual(transient.returncode, 0, transient.stderr)
        self.assertEqual(
            transient_calls.count(
                "list-timers --all --no-legend --no-pager fragment-ads-feed-update.timer"
            ),
            2,
        )

        restarted, restarted_calls, _ = run_helper(initially_active="1")
        self.assertEqual(restarted.returncode, 0, restarted.stderr)
        self.assertEqual(
            restarted_calls[:3],
            [
                "is-active --quiet fragment-ads-feed-update.timer",
                "stop fragment-ads-feed-update.timer",
                "daemon-reload",
            ],
        )
        self.assertIn("next trigger:", restarted.stdout)

        stop_failure, stop_failure_calls, _ = run_helper(
            initially_active="1", stop_fail="1"
        )
        self.assertNotEqual(stop_failure.returncode, 0)
        self.assertIn("could not stop the old feed timer", stop_failure.stderr)
        self.assertNotIn("enable --now", stop_failure_calls)

        activation_failure, activation_calls, _ = run_helper(enable_fail="1")
        self.assertNotEqual(activation_failure.returncode, 0)
        self.assertIn("ERROR: could not enable and start the feed timer.", activation_failure.stderr)
        self.assertNotIn("Feed timer is active", activation_failure.stdout)
        self.assertEqual(activation_calls[:3], [
            "is-active --quiet fragment-ads-feed-update.timer",
            "daemon-reload",
            "enable --now fragment-ads-feed-update.timer",
        ])
        self.assertEqual(activation_calls[-1], "disable --now fragment-ads-feed-update.timer")

        verification_failure, verification_calls, _ = run_helper(active="0")
        self.assertNotEqual(verification_failure.returncode, 0)
        self.assertIn("ERROR: feed timer is not active after enable --now.", verification_failure.stderr)
        self.assertNotIn("Feed timer is active", verification_failure.stdout)
        self.assertEqual(
            verification_calls[-1],
            "disable --now fragment-ads-feed-update.timer",
        )

        elapsed, elapsed_calls, _ = run_helper(next_trigger="-")
        self.assertNotEqual(elapsed.returncode, 0)
        self.assertIn("has no scheduled next trigger", elapsed.stderr)
        self.assertIn("\n- 2min", elapsed.stderr)
        self.assertNotIn("Feed timer is active (every five minutes)", elapsed.stdout)
        self.assertEqual(
            elapsed_calls[-1],
            "disable --now fragment-ads-feed-update.timer",
        )
        self.assertEqual(
            elapsed_calls.count(
                "list-timers --all --no-legend --no-pager fragment-ads-feed-update.timer"
            ),
            10,
        )

        no_feeds, no_feed_calls, _ = run_helper(feed_count="0")
        self.assertNotEqual(no_feeds.returncode, 0)
        self.assertIn("at least one feed", no_feeds.stderr)
        self.assertIn("disable --now fragment-ads-feed-update.timer", no_feed_calls)
        self.assertNotIn("enable --now fragment-ads-feed-update.timer", no_feed_calls)

        invalid_calendar, invalid_calls, invalid_analyze_calls = run_helper(calendar_fail="1")
        self.assertNotEqual(invalid_calendar.returncode, 0)
        self.assertIn("systemd rejected", invalid_calendar.stderr)
        self.assertEqual(invalid_calls, [])
        self.assertEqual(invalid_analyze_calls, ["timespan 5min"])

        unreadable_list, unreadable_calls, _ = run_helper(list_fail="1")
        self.assertNotEqual(unreadable_list.returncode, 0)
        self.assertIn("could not read the feed timer next trigger", unreadable_list.stderr)
        self.assertNotIn("Feed timer is active (every five minutes)", unreadable_list.stdout)
        self.assertEqual(
            unreadable_calls[-1],
            "disable --now fragment-ads-feed-update.timer",
        )

    def test_installer_resumes_missing_default_template_without_reinstalling(self):
        root = Path(__file__).resolve().parents[1]
        script = (root / "install.sh").read_text(encoding="utf-8")
        update_script = (root / "scripts" / "update-feed.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("--allow-missing-template --credentials /etc/x-ui/panel-credentials.env", script)
        self.assertIn("RESUME_PARTIAL=1", script)
        self.assertIn("xrayTemplateConfig-resume-", script)
        self.assertIn("--bootstrap-default-template", script)
        self.assertIn("BOOTSTRAP_TEMPLATE=1", update_script)
        self.assertIn("--template-fallback", update_script)
        self.assertIn("--insert-if-missing", update_script)

    def test_installer_installs_executable_helper_for_update_utilities(self):
        root = Path(__file__).resolve().parents[1]
        installer_script = (root / "install.sh").read_text(encoding="utf-8")
        bootstrap_script = (root / "bootstrap.sh").read_text(encoding="utf-8")
        for name in ("update-feed.sh", "update-geodata.sh"):
            update_script = (root / "scripts" / name).read_text(encoding="utf-8")
            self.assertIn('[[ -x "${HELPER}"', update_script)
        self.assertIn(
            'install -o root -g root -m 0755 "${HELPER}" '
            "/usr/local/lib/fragment-ads/xray_ads.py",
            installer_script,
        )
        self.assertIn(
            'install -o root -g root -m 0755 "${ADMIN_HELPER}" '
            "/usr/local/lib/fragment-ads/admin_backend.py",
            installer_script,
        )
        service_install = installer_script.index(
            "/etc/systemd/system/fragment-ads-feed-update.service"
        )
        timer_install = installer_script.index(
            "/etc/systemd/system/fragment-ads-feed-update.timer"
        )
        feeds_condition = installer_script.index("if (( FEED_COUNT > 0 )); then")
        self.assertLess(service_install, feeds_condition)
        self.assertLess(timer_install, feeds_condition)
        for required in (
            "scripts/admin_backend.py",
            "scripts/enable-feed-timer.sh",
            "systemd/fragment-ads-feed-update.service",
            "systemd/fragment-ads-feed-update.timer",
        ):
            self.assertIn(required, bootstrap_script)

    def test_existing_panel_xray_version_gate(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            xray = Path(temp_dir) / "xray"
            xray.write_bytes(b"fixture")
            xray.chmod(0o700)
            with mock.patch.object(
                installer.subprocess,
                "run",
                return_value=mock.Mock(
                    returncode=0, stdout="Xray 26.6.27 release", stderr=""
                ),
            ):
                installer.check_xray_compatibility(xray)
            with mock.patch.object(
                installer.subprocess,
                "run",
                return_value=mock.Mock(
                    returncode=0, stdout="Xray 26.7.11 release", stderr=""
                ),
            ):
                with self.assertRaisesRegex(
                    installer.ConfigError, "Refusing to downgrade or modify"
                ):
                    installer.check_xray_compatibility(xray)

    def test_release_extractor_accepts_only_expected_regular_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "release.tar.gz"
            destination = root / "stage"
            destination.mkdir()
            names = (
                "x-ui/x-ui",
                "x-ui/x-ui.sh",
                "x-ui/bin/xray-linux-amd64",
                "x-ui/bin/geoip.dat",
                "x-ui/bin/geosite.dat",
                "x-ui/x-ui.service.debian",
            )
            with tarfile.open(archive, "w:gz") as tar:
                for name in names:
                    payload = b"fixture"
                    item = tarfile.TarInfo(name)
                    item.size = len(payload)
                    item.mode = 0o755
                    tar.addfile(item, io.BytesIO(payload))
            installer.extract_release(archive, destination, "amd64")
            self.assertEqual((destination / "x-ui/bin/xray-linux-amd64").read_bytes(), b"fixture")

    def test_database_update_is_transactional_and_preserves_sniffing_extras(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db = Path(temp_dir) / "x-ui.db"
            candidate_path = Path(temp_dir) / "candidate.json"
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                """
            )
            connection.execute(
                "INSERT INTO settings VALUES (?, ?)",
                ("xrayTemplateConfig", json.dumps(template_fixture())),
            )
            connection.execute(
                "INSERT INTO inbounds (sniffing) VALUES (?)",
                ('{"enabled":false,"domainsExcluded":["example.org"]}',),
            )
            connection.commit()
            connection.close()
            candidate = installer.prepare_template(template_fixture(), installer.parse_feed(json.dumps(feed_doc()).encode()))
            candidate_path.write_text(json.dumps(candidate), encoding="utf-8")

            self.assertTrue(installer.template_changed(db, candidate_path))
            self.assertGreater(installer.apply_template(db, candidate_path), 0)
            connection = sqlite3.connect(db)
            sniffing = json.loads(connection.execute("SELECT sniffing FROM inbounds").fetchone()[0])
            stored = json.loads(connection.execute(
                "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
            ).fetchone()[0])
            connection.close()
            self.assertEqual(stored, candidate)
            self.assertTrue(sniffing["enabled"])
            self.assertTrue(sniffing["routeOnly"])
            self.assertEqual(sniffing["domainsExcluded"], ["example.org"])

    def test_invalid_sniffing_json_rolls_back_template_update(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            db = Path(temp_dir) / "x-ui.db"
            candidate_path = Path(temp_dir) / "candidate.json"
            original = json.dumps(template_fixture())
            connection = sqlite3.connect(db)
            connection.executescript(
                """
                CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE inbounds (id INTEGER PRIMARY KEY, sniffing TEXT);
                """
            )
            connection.execute("INSERT INTO settings VALUES ('xrayTemplateConfig', ?)", (original,))
            connection.execute("INSERT INTO inbounds (sniffing) VALUES ('not-json')")
            connection.commit()
            connection.close()
            candidate_path.write_text(
                json.dumps({"outbounds": [], "routing": {}}), encoding="utf-8"
            )

            with self.assertRaisesRegex(installer.ConfigError, "invalid sniffing JSON"):
                installer.apply_template(db, candidate_path)
            connection = sqlite3.connect(db)
            current = connection.execute(
                "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
            ).fetchone()[0]
            connection.close()
            self.assertEqual(current, original)


if __name__ == "__main__":
    unittest.main()
