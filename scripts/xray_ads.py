#!/usr/bin/env python3
"""Build and validate ads-only Sanaei/Xray egress configuration."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any


FEED_LIMIT = 1024 * 1024
FEED_CATALOG_LIMIT = 4 * 1024 * 1024
GEO_LIMIT = 128 * 1024 * 1024
DEFAULT_TEMPLATE_SHA256 = "636d8e29370a8a9452aaa3032909e2654e8afc02692950b4e44782ef94abce07"
GEOSITE_URL = (
    "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geosite.dat"
)
GEOIP_URL = (
    "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geoip.dat"
)
MANAGED_TAG_RE = re.compile(
    r"ads-(?:egress|transport)-(?:[0-9a-f]{16}-)?[1-9][0-9]*$"
)
BALANCER_TAG = "ads-balancer"
LEGACY_DIALER_TAG = "legacy-vless-transport"
SOCIAL_GEOSITE_CATEGORIES = (
    "CATEGORY-SOCIAL-MEDIA-NON-CN",
    "CATEGORY-SOCIAL-MEDIA-CN",
    "CATEGORY-SOCIAL-MEDIA-IR",
)
SOURCE_SOCIAL_GEOSITE_CATEGORIES = (
    "CATEGORY-SOCIAL-MEDIA-!CN",
    "CATEGORY-SOCIAL-MEDIA-CN",
    "CATEGORY-SOCIAL-MEDIA-IR",
)
TELEGRAM_GEOSITE_CATEGORY = "TELEGRAM"
TELEGRAM_GEOIP_CATEGORY = "TELEGRAM"
MANAGED_GEOSITE = {
    "ext:ads_geosite.dat:CATEGORY-ADS-ALL",
    *(f"ext:ads_geosite.dat:{category}" for category in SOCIAL_GEOSITE_CATEGORIES),
    f"ext:ads_geosite.dat:{TELEGRAM_GEOSITE_CATEGORY}",
    "ext:ads_geosite.dat:social",
    "ext:ads_geosite.dat:telegram",
}
MANAGED_GEOIP = {
    f"ext:ads_geoip.dat:{TELEGRAM_GEOIP_CATEGORY}",
    "ext:ads_geoip.dat:telegram",
}
LEGACY_ADS_TAGS = {"ads-proxy"}
LEGACY_GEOIP = {"ext:telegram_geoip.dat:telegram"}
HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@/?-]{0,2048}$")
FLOW_VALUES = {"", "xtls-rprx-vision"}
TLS_FINGERPRINTS = {
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random"
}


class ConfigError(Exception):
    """An expected, safe-to-display configuration error."""


def _fail(message: str) -> None:
    raise ConfigError(message)


def _private_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.parent.is_symlink() or path.is_symlink():
        _fail("Refusing to write through a symbolic link.")
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        else:
            os.chmod(temporary, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _read_default_template(path: Path) -> tuple[bytes, Any]:
    if path.is_symlink() or not path.is_file():
        _fail("The bundled Sanaei default template is missing or unsafe.")
    try:
        raw = path.read_bytes()
    except OSError:
        _fail("The bundled Sanaei default template could not be read.")
    if len(raw) > 256 * 1024 or not hmac.compare_digest(
        hashlib.sha256(raw).hexdigest(), DEFAULT_TEMPLATE_SHA256
    ):
        _fail("The bundled Sanaei default template failed its integrity check.")
    try:
        template = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("The bundled Sanaei default template is invalid.")
    if not isinstance(template, dict):
        _fail("The bundled Sanaei default template is invalid.")
    return raw, template


def _resolve_public_addresses(hostname: str) -> set[str]:
    try:
        addresses = {
            item[4][0]
            for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        }
    except OSError:
        _fail("The feed host could not be resolved.")
    if not addresses:
        _fail("The feed host did not resolve to an address.")
    for address in addresses:
        try:
            parsed_ip = ipaddress.ip_address(address)
        except ValueError:
            _fail("The feed host resolved to an invalid address.")
        if (
            not parsed_ip.is_global
            or parsed_ip.is_multicast
            or parsed_ip.is_unspecified
            or parsed_ip.is_reserved
        ):
            _fail("The feed host must resolve only to public IP addresses.")
    return addresses


def validate_feed_url(value: str, *, resolve: bool = True) -> str:
    if not isinstance(value, str) or not value:
        _fail("The feed URL is required.")
    if len(value) > 4096:
        _fail("The feed URL is too long.")
    try:
        parsed = urllib.parse.urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        _fail("The feed URL is malformed.")
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port not in (None, 443)
    ):
        _fail("Use an HTTPS feed URL without embedded credentials or a fragment.")
    if not TOKEN_RE.fullmatch(parsed.path.replace("%", "")) or not TOKEN_RE.fullmatch(
        parsed.query.replace("%", "")
    ):
        _fail("The feed URL contains unsupported characters.")
    if re.search(r"%(?![0-9A-Fa-f]{2})", parsed.path + parsed.query):
        _fail("The feed URL contains invalid percent encoding.")
    if resolve:
        _resolve_public_addresses(hostname)
    return value


def save_feed_url(path: Path, value: str) -> None:
    _private_write(path, (validate_feed_url(value) + "\n").encode("utf-8"))


def _read_hidden_from_stdin() -> str:
    try:
        import termios

        fd = sys.stdin.fileno()
        original_settings = termios.tcgetattr(fd)
    except (AttributeError, ImportError, OSError, ValueError):
        _fail("The interactive terminal is unavailable or cannot hide typed input.")

    hidden_settings = original_settings[:]
    hidden_settings[3] &= ~termios.ECHO
    try:
        try:
            termios.tcsetattr(fd, termios.TCSANOW, hidden_settings)
        except OSError:
            _fail("Could not disable terminal echo; the feed URL was not read.")
        try:
            print(
                "Enter the HTTPS JSON feed URL below and press Enter. "
                "Your input will remain hidden.",
                file=sys.stderr,
                flush=True,
            )
            print(
                "Xray JSON feed URL (hidden): ",
                end="",
                file=sys.stderr,
                flush=True,
            )
            value = sys.stdin.readline(4098)
        except OSError:
            _fail("Could not read the feed URL from the interactive terminal.")
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, original_settings)
        except OSError:
            _fail("Could not restore terminal settings; close this session safely.")
        print(file=sys.stderr, flush=True)

    return value.strip()


def prompt_feed(path: Path) -> None:
    try:
        terminal = open("/dev/tty", "r+", encoding="utf-8")
    except OSError:
        try:
            stdin_is_terminal = sys.stdin.isatty()
        except (OSError, ValueError):
            stdin_is_terminal = False
        if not stdin_is_terminal:
            _fail(
                "No usable terminal is available; run the documented command "
                "from an interactive SSH session with a PTY."
            )
        value = _read_hidden_from_stdin()
    else:
        with terminal:
            print(
                "Enter the HTTPS JSON feed URL below and press Enter. "
                "Your input will remain hidden.",
                file=terminal,
                flush=True,
            )
            value = getpass.getpass(
                "Xray JSON feed URL (hidden): ", stream=terminal
            ).strip()
    save_feed_url(path, value)


def read_feed_url(path: Path) -> str:
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or (
            os.name == "posix" and info.st_mode & 0o077
        ):
            _fail("The saved feed URL file must be a root-only regular file.")
        if info.st_size > 4096:
            _fail("The saved feed URL file is too large.")
        if os.name == "posix" and (
            info.st_nlink != 1
            or (os.geteuid() == 0 and info.st_uid != 0)
        ):
            _fail("The saved feed URL file must be a single-link root-owned file.")
        return validate_feed_url(path.read_text(encoding="utf-8").strip())
    except FileNotFoundError:
        _fail("No saved feed URL exists; configure it with the installer first.")


def _read_url(url: str, limit: int) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Fragment-Ads-Installer",
            "Cache-Control": "no-cache, no-store, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )
    context = ssl.create_default_context()
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _PublicHttpsRedirect(),
            _PinnedHttpsHandler(context=context),
        )
        with opener.open(request, timeout=30) as response:
            final_url = urllib.parse.urlsplit(response.geturl())
            if response.status != 200 or final_url.scheme != "https":
                _fail("The HTTPS download returned an unexpected response.")
            payload = response.read(limit + 1)
            if len(payload) > limit:
                _fail("The downloaded file exceeds its configured size limit.")
            return payload
    except ConfigError:
        raise
    except (OSError, urllib.error.URLError, TimeoutError):
        _fail("The HTTPS download failed; the URL and response details were withheld.")


class _PublicHttpsRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        validate_feed_url(new_url)
        return super().redirect_request(request, response, code, message, headers, new_url)


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, *, context: ssl.SSLContext, addresses: set[str]):
        super().__init__(host, context=context)
        self._public_addresses = sorted(addresses)

    def connect(self) -> None:
        if self._tunnel_host:
            _fail("HTTPS proxies are not supported for feed downloads.")
        last_error: OSError | None = None
        for address in self._public_addresses:
            try:
                sock = socket.create_connection((address, self.port), self.timeout)
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                return
            except OSError as exc:
                last_error = exc
        if last_error:
            raise last_error
        _fail("The feed host has no usable public address.")


class _PinnedHttpsHandler(urllib.request.HTTPSHandler):
    def https_open(self, request: urllib.request.Request):
        hostname = urllib.parse.urlsplit(request.full_url).hostname
        if not hostname:
            _fail("The feed URL is malformed.")
        addresses = _resolve_public_addresses(hostname)
        return self.do_open(
            lambda host, **kwargs: _PinnedHttpsConnection(
                host, context=self._context, addresses=addresses
            ),
            request,
            context=self._context,
        )


def _hostname(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253:
        _fail(f"{label} is invalid.")
    candidate = value.strip().rstrip(".")
    if candidate != value or not HOST_RE.fullmatch(candidate):
        _fail(f"{label} is invalid.")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        try:
            ascii_host = candidate.encode("idna").decode("ascii").lower()
        except UnicodeError:
            _fail(f"{label} is invalid.")
        labels = ascii_host.split(".")
        if any(
            not label_part
            or len(label_part) > 63
            or label_part.startswith("-")
            or label_part.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", label_part)
            for label_part in labels
        ):
            _fail(f"{label} is invalid.")
        return ascii_host


def _short_string(value: Any, label: str, maximum: int = 2048) -> str:
    if not isinstance(value, str) or len(value) > maximum or any(ord(char) < 0x20 for char in value):
        _fail(f"{label} is invalid.")
    return value


def _valid_hex(value: Any, label: str, max_length: int) -> str:
    if not isinstance(value, str) or len(value) > max_length or len(value) % 2:
        _fail(f"{label} is invalid.")
    if value and not re.fullmatch(r"[0-9a-fA-F]+", value):
        _fail(f"{label} is invalid.")
    return value.lower()


def _tls_settings(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail("TLS settings must be an object.")
    result: dict[str, Any] = {}
    if "serverName" in value:
        result["serverName"] = _hostname(value["serverName"], "TLS serverName")
    if "allowInsecure" in value and value["allowInsecure"] is not False:
        _fail("TLS allowInsecure must be false.")
    if "alpn" in value:
        alpn = value["alpn"]
        if (
            not isinstance(alpn, list)
            or not 1 <= len(alpn) <= 4
            or any(not isinstance(item, str) or item not in {"h2", "http/1.1"} for item in alpn)
        ):
            _fail("TLS ALPN contains an unsupported value.")
        result["alpn"] = list(dict.fromkeys(alpn))
    if "fingerprint" in value:
        fingerprint = value["fingerprint"]
        if not isinstance(fingerprint, str) or fingerprint not in TLS_FINGERPRINTS:
            _fail("TLS fingerprint is unsupported.")
        result["fingerprint"] = fingerprint
    return result


def _reality_settings(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail("REALITY settings must be an object.")
    server_name = _hostname(value.get("serverName"), "REALITY serverName")
    fingerprint = value.get("fingerprint")
    if not isinstance(fingerprint, str) or fingerprint not in TLS_FINGERPRINTS:
        _fail("REALITY fingerprint is unsupported.")
    public_key = value.get("publicKey")
    if not isinstance(public_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", public_key):
        _fail("REALITY publicKey is invalid.")
    short_id = _valid_hex(value.get("shortId", ""), "REALITY shortId", 16)
    spider_x = _short_string(value.get("spiderX", ""), "REALITY spiderX", 256)
    if spider_x and not spider_x.startswith("/"):
        _fail("REALITY spiderX must be an absolute path.")
    return {
        "serverName": server_name,
        "fingerprint": fingerprint,
        "publicKey": public_key,
        "shortId": short_id,
        "spiderX": spider_x,
    }


def _transport_settings(network: str, value: dict[str, Any]) -> dict[str, Any]:
    if network == "tcp":
        tcp = value.get("tcpSettings", {})
        if not isinstance(tcp, dict):
            _fail("TCP settings must be an object.")
        header = tcp.get("header", {"type": "none"})
        if header != {"type": "none"}:
            _fail("Only plain TCP headers are supported.")
        return {"tcpSettings": {"header": {"type": "none"}}}
    if network == "ws":
        ws = value.get("wsSettings")
        if not isinstance(ws, dict):
            _fail("WebSocket transport requires wsSettings.")
        path = _short_string(ws.get("path", "/"), "WebSocket path", 1024)
        if not path.startswith("/") or any(ord(char) < 0x20 for char in path):
            _fail("WebSocket path is invalid.")
        headers = ws.get("headers", {})
        if not isinstance(headers, dict) or set(headers) - {"Host"}:
            _fail("Only the WebSocket Host header is supported.")
        result: dict[str, Any] = {"path": path}
        if "Host" in headers:
            result["headers"] = {"Host": _hostname(headers["Host"], "WebSocket Host")}
        return {"wsSettings": result}
    grpc = value.get("grpcSettings")
    if not isinstance(grpc, dict):
        _fail("gRPC transport requires grpcSettings.")
    service_name = _short_string(grpc.get("serviceName", ""), "gRPC serviceName", 256)
    if not re.fullmatch(r"[A-Za-z0-9._/-]*", service_name):
        _fail("gRPC serviceName is invalid.")
    result = {"serviceName": service_name}
    if "authority" in grpc:
        result["authority"] = _hostname(grpc["authority"], "gRPC authority")
    if "multiMode" in grpc:
        if not isinstance(grpc["multiMode"], bool):
            _fail("gRPC multiMode must be boolean.")
        result["multiMode"] = grpc["multiMode"]
    return {"grpcSettings": result}


def _build_vless(
    record: Any,
    index: int,
    *,
    expected_dialer: str | None = None,
    output_dialer: str | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    if not isinstance(record, dict) or record.get("protocol") != "vless":
        _fail(f"Feed entry {index} is not a VLESS outbound.")
    if strict and set(record) - {
        "tag", "protocol", "settings", "streamSettings", "mux"
    }:
        _fail(f"Feed entry {index} has unsupported VLESS outbound fields.")
    if strict and "mux" in record:
        mux = record["mux"]
        if (
            not isinstance(mux, dict)
            or set(mux) != {"enabled", "concurrency"}
            or mux["enabled"] is not False
            or type(mux["concurrency"]) is not int
            or mux["concurrency"] != -1
        ):
            _fail(f"Feed entry {index} has unsupported VLESS mux settings.")
    if "proxySettings" in record:
        _fail(f"Feed entry {index} requires an unsupported proxy dependency.")
    settings = record.get("settings")
    if not isinstance(settings, dict) or (strict and set(settings) != {"vnext"}):
        _fail(f"Feed entry {index} has invalid VLESS settings.")
    servers = settings.get("vnext")
    if not isinstance(servers, list) or len(servers) != 1 or not isinstance(servers[0], dict):
        _fail(f"Feed entry {index} must contain exactly one VLESS server.")
    server = servers[0]
    if strict and set(server) != {"address", "port", "users"}:
        _fail(f"Feed entry {index} has unsupported VLESS server fields.")
    address = _hostname(server.get("address"), f"Feed entry {index} address")
    port = server.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        _fail(f"Feed entry {index} port is invalid.")
    users = server.get("users")
    if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict):
        _fail(f"Feed entry {index} must contain exactly one VLESS user.")
    user = users[0]
    if strict and set(user) - {"id", "encryption", "flow", "level"}:
        _fail(f"Feed entry {index} has unsupported VLESS user fields.")
    try:
        identifier = str(uuid.UUID(user.get("id", "")))
    except (ValueError, AttributeError, TypeError):
        _fail(f"Feed entry {index} UUID is invalid.")
    encryption = user.get("encryption", "none")
    if encryption != "none":
        _fail(f"Feed entry {index} uses unsupported VLESS encryption.")
    outbound_user: dict[str, Any] = {"id": identifier, "encryption": "none"}
    if "level" in user:
        level = user["level"]
        if not isinstance(level, int) or isinstance(level, bool) or not 0 <= level <= 255:
            _fail(f"Feed entry {index} VLESS user level is invalid.")
        outbound_user["level"] = level
    flow = user.get("flow", "")
    if not isinstance(flow, str) or flow not in FLOW_VALUES:
        _fail(f"Feed entry {index} uses an unsupported VLESS flow.")
    if flow:
        outbound_user["flow"] = flow

    stream = record.get("streamSettings", {})
    if not isinstance(stream, dict):
        _fail(f"Feed entry {index} streamSettings is invalid.")
    if strict:
        allowed_stream_fields = {
            "network", "security", "tcpSettings", "sockopt", "tlsSettings",
            "realitySettings",
        }
        if set(stream) - allowed_stream_fields:
            _fail(f"Feed entry {index} has unsupported stream settings.")
        tcp = stream.get("tcpSettings")
        if (
            stream.get("network") != "tcp"
            or not isinstance(tcp, dict)
            or set(tcp) != {"header"}
            or tcp.get("header") != {"type": "none"}
        ):
            _fail(f"Feed entry {index} must use plain TCP with a none header.")
        if stream.get("sockopt") != {"dialerProxy": expected_dialer}:
            _fail(f"Feed entry {index} has an unexpected dialer dependency.")
        if expected_dialer != LEGACY_DIALER_TAG or not output_dialer:
            _fail(f"Feed entry {index} has an unsupported dialer dependency.")
    elif "sockopt" in stream:
        _fail(f"Feed entry {index} uses unsupported socket or dialer settings.")
    network = stream.get("network", "tcp")
    if not isinstance(network, str) or network not in {"tcp", "ws", "grpc"}:
        _fail(f"Feed entry {index} transport is unsupported.")
    if strict and network != "tcp":
        _fail(f"Feed entry {index} transport must be TCP.")
    security = stream.get("security", "none")
    if not isinstance(security, str) or security not in {"none", "tls", "reality"}:
        _fail(f"Feed entry {index} security mode is unsupported.")
    if strict:
        if security == "tls":
            tls = stream.get("tlsSettings", {})
            if (
                "realitySettings" in stream
                or not isinstance(tls, dict)
                or set(tls) - {"serverName", "allowInsecure", "alpn", "fingerprint"}
            ):
                _fail(f"Feed entry {index} has unsupported TLS settings.")
        elif security == "reality":
            reality = stream.get("realitySettings")
            if (
                "tlsSettings" in stream
                or not isinstance(reality, dict)
                or set(reality) - {"serverName", "fingerprint", "publicKey", "shortId", "spiderX"}
            ):
                _fail(f"Feed entry {index} has unsupported REALITY settings.")
        elif "tlsSettings" in stream or "realitySettings" in stream:
            _fail(f"Feed entry {index} has security settings that do not match its mode.")
    outbound: dict[str, Any] = {
        "tag": f"ads-egress-{index}",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {"address": address, "port": port, "users": [outbound_user]}
            ]
        },
        "streamSettings": {
            "network": network,
            "security": security,
            **_transport_settings(network, stream),
        },
    }
    if strict:
        outbound["streamSettings"]["sockopt"] = {"dialerProxy": output_dialer}
    if security == "tls":
        outbound["streamSettings"]["tlsSettings"] = _tls_settings(
            stream.get("tlsSettings", {})
        )
    elif security == "reality":
        outbound["streamSettings"]["realitySettings"] = _reality_settings(
            stream.get("realitySettings")
        )
    return outbound


def _build_common_stream(stream: Any, index: int) -> dict[str, Any]:
    if not isinstance(stream, dict) or set(stream) - {
        "network", "security", "tcpSettings", "wsSettings", "grpcSettings",
        "tlsSettings", "realitySettings",
    }:
        _fail(f"Feed entry {index} has unsupported stream settings.")
    network = stream.get("network", "tcp")
    if not isinstance(network, str) or network not in {"tcp", "ws", "grpc"}:
        _fail(f"Feed entry {index} transport is unsupported.")
    security = stream.get("security", "none")
    if not isinstance(security, str) or security not in {"none", "tls", "reality"}:
        _fail(f"Feed entry {index} security mode is unsupported.")
    result: dict[str, Any] = {
        "network": network,
        "security": security,
        **_transport_settings(network, stream),
    }
    if security == "tls":
        if "realitySettings" in stream:
            _fail(f"Feed entry {index} has security settings that do not match its mode.")
        result["tlsSettings"] = _tls_settings(stream.get("tlsSettings", {}))
    elif security == "reality":
        if "tlsSettings" in stream:
            _fail(f"Feed entry {index} has security settings that do not match its mode.")
        result["realitySettings"] = _reality_settings(stream.get("realitySettings"))
    elif "tlsSettings" in stream or "realitySettings" in stream:
        _fail(f"Feed entry {index} has security settings that do not match its mode.")
    return result


def _server_address(server: Any, index: int, protocol: str) -> tuple[str, int]:
    if not isinstance(server, dict):
        _fail(f"Feed entry {index} has invalid {protocol} server settings.")
    address = _hostname(server.get("address"), f"Feed entry {index} address")
    port = server.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        _fail(f"Feed entry {index} port is invalid.")
    return address, port


def _build_vmess(record: dict[str, Any], index: int) -> dict[str, Any]:
    settings = record.get("settings")
    servers = settings.get("vnext") if isinstance(settings, dict) else None
    if not isinstance(servers, list) or len(servers) != 1:
        _fail(f"Feed entry {index} must contain exactly one VMess server.")
    server = servers[0]
    address, port = _server_address(server, index, "VMess")
    users = server.get("users")
    if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict):
        _fail(f"Feed entry {index} must contain exactly one VMess user.")
    user = users[0]
    try:
        identifier = str(uuid.UUID(user.get("id", "")))
    except (ValueError, AttributeError, TypeError):
        _fail(f"Feed entry {index} UUID is invalid.")
    alter_id = user.get("alterId", 0)
    if not isinstance(alter_id, int) or isinstance(alter_id, bool) or alter_id != 0:
        _fail(f"Feed entry {index} uses an unsupported VMess alterId.")
    security = user.get("security", "auto")
    if not isinstance(security, str) or security not in {
        "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero",
    }:
        _fail(f"Feed entry {index} uses unsupported VMess security.")
    level = user.get("level", 0)
    if not isinstance(level, int) or isinstance(level, bool) or not 0 <= level <= 255:
        _fail(f"Feed entry {index} VMess user level is invalid.")
    if set(user) - {"id", "alterId", "security", "level"}:
        _fail(f"Feed entry {index} has unsupported VMess user fields.")
    if set(settings) != {"vnext"} or set(server) != {"address", "port", "users"}:
        _fail(f"Feed entry {index} has unsupported VMess settings.")
    return {
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": address, "port": port,
                "users": [{"id": identifier, "alterId": 0, "security": security, "level": level}],
            }]
        },
        "streamSettings": _build_common_stream(record.get("streamSettings", {}), index),
    }


def _build_trojan(record: dict[str, Any], index: int) -> dict[str, Any]:
    settings = record.get("settings")
    servers = settings.get("servers") if isinstance(settings, dict) else None
    if not isinstance(servers, list) or len(servers) != 1 or set(settings) != {"servers"}:
        _fail(f"Feed entry {index} must contain exactly one Trojan server.")
    server = servers[0]
    address, port = _server_address(server, index, "Trojan")
    password = _short_string(server.get("password"), "Trojan password", 256)
    if not password or set(server) != {"address", "port", "password"}:
        _fail(f"Feed entry {index} has unsupported Trojan server settings.")
    return {
        "protocol": "trojan",
        "settings": {"servers": [{"address": address, "port": port, "password": password}]},
        "streamSettings": _build_common_stream(record.get("streamSettings", {}), index),
    }


def _build_shadowsocks(record: dict[str, Any], index: int) -> dict[str, Any]:
    settings = record.get("settings")
    servers = settings.get("servers") if isinstance(settings, dict) else None
    if not isinstance(servers, list) or len(servers) != 1 or set(settings) != {"servers"}:
        _fail(f"Feed entry {index} must contain exactly one Shadowsocks server.")
    server = servers[0]
    address, port = _server_address(server, index, "Shadowsocks")
    method = server.get("method")
    supported_methods = {
        "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305",
        "chacha20-ietf-poly1305", "xchacha20-poly1305",
    }
    password = _short_string(server.get("password"), "Shadowsocks password", 256)
    if (
        method not in supported_methods or not password
        or set(server) != {"address", "port", "method", "password"}
        or "streamSettings" in record
    ):
        _fail(f"Feed entry {index} has unsupported Shadowsocks settings.")
    return {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{"address": address, "port": port, "method": method, "password": password}]
        },
    }


def _build_socks_or_http(record: dict[str, Any], index: int) -> dict[str, Any]:
    protocol = record["protocol"]
    settings = record.get("settings")
    servers = settings.get("servers") if isinstance(settings, dict) else None
    if not isinstance(servers, list) or len(servers) != 1 or set(settings) != {"servers"}:
        _fail(f"Feed entry {index} must contain exactly one {protocol} server.")
    server = servers[0]
    address, port = _server_address(server, index, protocol)
    if set(server) - {"address", "port", "users"}:
        _fail(f"Feed entry {index} has unsupported {protocol} server settings.")
    output_server: dict[str, Any] = {"address": address, "port": port}
    users = server.get("users", [])
    if not isinstance(users, list) or len(users) > 1:
        _fail(f"Feed entry {index} must contain at most one {protocol} user.")
    if users:
        user = users[0]
        if (
            not isinstance(user, dict) or set(user) - {"user", "pass"}
            or not isinstance(user.get("user"), str)
            or not isinstance(user.get("pass"), str)
            or not user["user"] or not user["pass"]
        ):
            _fail(f"Feed entry {index} has invalid {protocol} credentials.")
        output_server["users"] = [{"user": _short_string(user["user"], "Proxy user", 256),
                                   "pass": _short_string(user["pass"], "Proxy password", 256)}]
    if protocol == "socks":
        version = settings.get("version", "5")
        if version != "5" or set(settings) - {"servers", "version"}:
            _fail(f"Feed entry {index} uses unsupported SOCKS settings.")
        result_settings = {"servers": [output_server], "version": "5"}
    else:
        if set(settings) != {"servers"}:
            _fail(f"Feed entry {index} has unsupported HTTP proxy settings.")
        result_settings = {"servers": [output_server]}
    if "streamSettings" in record or set(record) - {"tag", "protocol", "settings"}:
        _fail(f"Feed entry {index} has unsupported {protocol} outbound fields.")
    return {"protocol": protocol, "settings": result_settings}


def _build_outbound(record: Any, index: int) -> dict[str, Any]:
    if not isinstance(record, dict):
        _fail(f"Feed entry {index} is not an outbound object.")
    protocol = record.get("protocol")
    if protocol == "vless":
        return _build_vless(record, index)
    if protocol == "vmess":
        return _build_vmess(record, index)
    if protocol == "trojan":
        return _build_trojan(record, index)
    if protocol == "shadowsocks":
        return _build_shadowsocks(record, index)
    if protocol in {"socks", "http"}:
        return _build_socks_or_http(record, index)
    _fail(f"Feed entry {index} uses an unsupported outbound protocol.")


def _is_managed_tag(value: Any) -> bool:
    return isinstance(value, str) and (
        value in LEGACY_ADS_TAGS or bool(MANAGED_TAG_RE.fullmatch(value))
    )


def _redirect_target(value: Any, index: int) -> str:
    if not isinstance(value, str):
        _fail(f"Feed entry {index} has an invalid legacy redirect.")
    match = re.fullmatch(r"((?:[0-9]{1,3}\.){3}[0-9]{1,3}):([1-9][0-9]{0,4})", value)
    if not match:
        _fail(f"Feed entry {index} redirect must be a public IPv4 address and port.")
    try:
        address = ipaddress.IPv4Address(match.group(1))
        port = int(match.group(2))
    except ValueError:
        _fail(f"Feed entry {index} redirect must be a public IPv4 address and port.")
    if not address.is_global or not 1 <= port <= 65535:
        _fail(f"Feed entry {index} redirect must be a public IPv4 address and port.")
    return f"{address}:{port}"


def _build_config_entry(document: Any, index: int) -> list[dict[str, Any]]:
    if not isinstance(document, dict) or not isinstance(document.get("outbounds"), list):
        _fail(f"Feed entry {index} must be a full Xray config with an outbounds array.")
    outbounds = document["outbounds"]
    if any(not isinstance(item, dict) for item in outbounds):
        _fail(f"Feed entry {index} contains an invalid outbound.")
    tags = [item["tag"] for item in outbounds if isinstance(item.get("tag"), str)]
    if len(tags) != len(set(tags)):
        _fail(f"Feed entry {index} contains duplicate outbound tags.")

    dependencies = [
        item for item in outbounds if item.get("tag") == LEGACY_DIALER_TAG
    ]
    if dependencies:
        named_proxy = [item for item in outbounds if item.get("tag") == "proxy"]
        if len(dependencies) != 1 or len(named_proxy) != 1 or named_proxy[0].get("protocol") != "vless":
            _fail(f"Feed entry {index} has an unsupported legacy VLESS dependency.")
        dependency = dependencies[0]
        if (
            dependency.get("protocol") != "freedom"
            or set(dependency) != {"tag", "protocol", "settings"}
            or not isinstance(dependency.get("settings"), dict)
            or set(dependency["settings"]) != {"redirect"}
        ):
            _fail(f"Feed entry {index} has an unsupported legacy transport dependency.")
        redirect = _redirect_target(dependency["settings"]["redirect"], index)
        transport_tag = f"ads-transport-{index}"
        proxy = _build_vless(
            named_proxy[0], index, expected_dialer=LEGACY_DIALER_TAG,
            output_dialer=transport_tag, strict=True,
        )
        return [
            {"tag": transport_tag, "protocol": "freedom", "settings": {"redirect": redirect}},
            proxy,
        ]
    built = []
    for outbound in outbounds:
        protocol = outbound.get("protocol")
        if protocol in {"freedom", "blackhole"}:
            continue
        built.append(_build_outbound(outbound, index))
    if not built:
        _fail(f"Feed entry {index} has no supported proxy outbound.")
    return built


def parse_feed(payload: bytes) -> list[dict[str, Any]]:
    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def reject_constant(value: str):
        raise ValueError(f"unsupported JSON constant: {value}")

    try:
        document = json.loads(
            payload, object_pairs_hook=unique_keys, parse_constant=reject_constant
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        _fail("The feed is not valid UTF-8 JSON or contains duplicate object keys.")
    if isinstance(document, list) and document and all(
        isinstance(item, dict) and isinstance(item.get("outbounds"), list)
        for item in document
    ):
        result: list[dict[str, Any]] = []
        index = 1
        redirects: set[str] = set()
        for item in document:
            built = _build_config_entry(item, index)
            for outbound in built:
                tag = outbound.get("tag")
                if outbound.get("protocol") in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}:
                    if not tag or tag == f"ads-egress-{index}":
                        outbound["tag"] = f"ads-egress-{index}"
                    index += 1
                elif outbound.get("protocol") == "freedom" and isinstance(tag, str) and tag.startswith("ads-transport-"):
                    redirect = outbound.get("settings", {}).get("redirect")
                    if isinstance(redirect, str):
                        redirects.add(redirect)
            result.extend(built)
        if len(redirects) > 1:
            _fail("Legacy redirect dependencies must use one consistent IPv4:port.")
        return result
    if isinstance(document, list):
        records = document
    elif isinstance(document, dict) and isinstance(document.get("outbounds"), list):
        records = [
            item for item in document["outbounds"]
            if not isinstance(item, dict) or item.get("protocol") not in {"freedom", "blackhole"}
        ]
    else:
        _fail("The feed must be a JSON array or contain an outbounds array.")
    if not records:
        _fail("The feed must contain at least one supported proxy outbound.")
    result = []
    for index, item in enumerate(records, start=1):
        outbound = _build_outbound(item, index)
        outbound["tag"] = f"ads-egress-{index}"
        result.append(outbound)
    return result


def read_feed_catalog(path: Path, *, allow_missing: bool = False) -> list[dict[str, str]]:
    if path.is_symlink():
        _fail("The saved feed catalog is unsafe.")
    if not path.exists():
        if allow_missing:
            return []
        _fail("No feed catalog is configured.")
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > FEED_CATALOG_LIMIT:
            _fail("The saved feed catalog is unsafe or too large.")
        if os.name == "posix" and (
            info.st_mode & 0o077
            or info.st_nlink != 1
            or (os.geteuid() == 0 and info.st_uid != 0)
        ):
            _fail("The saved feed catalog must be a root-only regular file.")
        raw = path.read_bytes()
    except OSError:
        _fail("The saved feed catalog could not be read.")

    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        document = json.loads(raw, object_pairs_hook=unique_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        _fail("The saved feed catalog is invalid.")
    if (
        not isinstance(document, dict)
        or set(document) != {"version", "feeds"}
        or document.get("version") != 1
        or not isinstance(document.get("feeds"), list)
    ):
        _fail("The saved feed catalog has an unsupported format.")
    result: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in document["feeds"]:
        if (
            not isinstance(item, dict)
            or set(item) != {"id", "url"}
            or not isinstance(item.get("id"), str)
            or not re.fullmatch(r"[a-f0-9]{16}", item["id"])
            or item["id"] in seen
        ):
            _fail("The saved feed catalog contains an invalid entry.")
        seen.add(item["id"])
        url = validate_feed_url(item.get("url"), resolve=False)
        result.append({"id": item["id"], "url": url})
    return result


def write_feed_catalog(path: Path, feeds: list[dict[str, str]]) -> None:
    if path.is_symlink():
        _fail("Refusing to write through a symbolic link.")
    if any(
        not isinstance(item, dict)
        or set(item) != {"id", "url"}
        or not isinstance(item.get("id"), str)
        or not re.fullmatch(r"[a-f0-9]{16}", item["id"])
        for item in feeds
    ) or len({item["id"] for item in feeds}) != len(feeds):
        _fail("The feed catalog entries are invalid.")
    for item in feeds:
        validate_feed_url(item["url"], resolve=False)
    encoded = json.dumps(
        {"version": 1, "feeds": feeds},
        separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8") + b"\n"
    if len(encoded) > FEED_CATALOG_LIMIT:
        _fail("The feed catalog exceeds its configured size limit.")
    _private_write(path, encoded)


def redacted_feed_list(feeds: list[dict[str, str]]) -> list[dict[str, str]]:
    return [{"id": item["id"], "status": "configured"} for item in feeds]


def _validate_feed_payload(url: str) -> None:
    payload = _read_url(url, FEED_LIMIT)
    parse_feed(payload)


def add_feed_to_catalog(path: Path, url: str) -> dict[str, str]:
    checked_url = validate_feed_url(url)
    _validate_feed_payload(checked_url)
    feeds = read_feed_catalog(path, allow_missing=True)
    entry = {"id": secrets.token_hex(8), "url": checked_url}
    feeds.append(entry)
    write_feed_catalog(path, feeds)
    return {"id": entry["id"], "status": "configured"}


def replace_feed_in_catalog(path: Path, feed_id: str, url: str) -> dict[str, str]:
    if not isinstance(feed_id, str) or not re.fullmatch(r"[a-f0-9]{16}", feed_id):
        _fail("The selected feed ID is invalid.")
    checked_url = validate_feed_url(url)
    _validate_feed_payload(checked_url)
    feeds = read_feed_catalog(path)
    for entry in feeds:
        if entry["id"] == feed_id:
            entry["url"] = checked_url
            write_feed_catalog(path, feeds)
            return {"id": feed_id, "status": "configured"}
    _fail("The selected feed does not exist.")


def remove_feed_from_catalog(path: Path, feed_id: str) -> list[dict[str, str]]:
    if not isinstance(feed_id, str) or not re.fullmatch(r"[a-f0-9]{16}", feed_id):
        _fail("The selected feed ID is invalid.")
    feeds = read_feed_catalog(path)
    remaining = [entry for entry in feeds if entry["id"] != feed_id]
    if len(remaining) == len(feeds):
        _fail("The selected feed does not exist.")
    write_feed_catalog(path, remaining)
    return redacted_feed_list(remaining)


def initialize_feed_catalog(url_file: Path, catalog_file: Path) -> None:
    if catalog_file.exists():
        _fail("A feed catalog already exists; refusing to overwrite it.")
    url = read_feed_url(url_file)
    _validate_feed_payload(url)
    write_feed_catalog(catalog_file, [{"id": secrets.token_hex(8), "url": url}])


def initialize_empty_feed_catalog(catalog_file: Path) -> None:
    if catalog_file.exists() or catalog_file.is_symlink():
        _fail("A feed catalog already exists; refusing to overwrite it.")
    write_feed_catalog(catalog_file, [])


def _namespace_feed_endpoints(
    feed_id: str, endpoints: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    mapping: dict[str, str] = {}
    next_endpoint = 1
    next_transport = 1
    for item in endpoints:
        old_tag = item.get("tag")
        if not isinstance(old_tag, str):
            _fail("A validated feed produced an outbound without a tag.")
        if old_tag.startswith("ads-egress-"):
            mapping[old_tag] = f"ads-egress-{feed_id}-{next_endpoint}"
            next_endpoint += 1
        elif old_tag.startswith("ads-transport-"):
            mapping[old_tag] = f"ads-transport-{feed_id}-{next_transport}"
            next_transport += 1
        else:
            _fail("A validated feed produced an unexpected outbound tag.")
    result = json.loads(json.dumps(endpoints))
    for item in result:
        item["tag"] = mapping[item["tag"]]
        stream = item.get("streamSettings")
        if isinstance(stream, dict):
            sockopt = stream.get("sockopt")
            if isinstance(sockopt, dict) and "dialerProxy" in sockopt:
                old_dialer = sockopt["dialerProxy"]
                if old_dialer not in mapping:
                    _fail("A validated feed produced an unresolved outbound dependency.")
                sockopt["dialerProxy"] = mapping[old_dialer]
    return result


def prepare_from_feed_catalog(
    db_path: Path,
    catalog_path: Path,
    output: Path,
    feed_output: Path,
    template_fallback: Path | None = None,
) -> None:
    feeds = read_feed_catalog(catalog_path)
    endpoints: list[dict[str, Any]] = []
    for feed in feeds:
        url = validate_feed_url(feed["url"])
        payload = _read_url(url, FEED_LIMIT)
        endpoints.extend(_namespace_feed_endpoints(feed["id"], parse_feed(payload)))
    _private_write(
        feed_output,
        (json.dumps(endpoints, separators=(",", ":"), ensure_ascii=False) + "\n").encode(),
    )
    connection, template = _load_template(db_path, template_fallback)
    connection.close()
    candidate = prepare_template(template, endpoints)
    _private_write(
        output,
        (json.dumps(candidate, separators=(",", ":"), ensure_ascii=False) + "\n").encode(),
    )


def _has_match(rule: dict[str, Any]) -> bool:
    return any(
        key in rule
        for key in (
            "inboundTag", "domain", "ip", "port", "source", "protocol", "network",
            "sourcePort", "user", "attrs",
        )
    )


def _values(rule: dict[str, Any], key: str) -> list[str]:
    value = rule.get(key, [])
    if isinstance(value, str):
        return [value]
    return value if isinstance(value, list) and all(isinstance(item, str) for item in value) else []


def _is_blackhole(outbound: Any) -> bool:
    return isinstance(outbound, dict) and outbound.get("protocol") == "blackhole"


def prepare_template(template: Any, endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(template, dict):
        _fail("The saved Xray template is not a JSON object.")
    result = json.loads(json.dumps(template))
    outbounds = result.get("outbounds")
    routing = result.get("routing")
    if not isinstance(outbounds, list) or not isinstance(routing, dict):
        _fail("The saved Xray template has no supported outbounds or routing section.")
    outbounds[:] = [
        item
        for item in outbounds
        if not (
            isinstance(item, dict)
            and (_is_managed_tag(item.get("tag")) or item.get("tag") == BALANCER_TAG)
        )
    ]
    tag_values = [
        item.get("tag")
        for item in outbounds
        if isinstance(item, dict) and item.get("tag") is not None
    ]
    tags = set(tag_values)
    if len(tags) != len(tag_values):
        _fail("The existing Xray template contains duplicate outbound tags.")
    direct = next(
        (
            item
            for item in outbounds
            if isinstance(item, dict)
            and item.get("tag") == "direct"
            and item.get("protocol") == "freedom"
        ),
        None,
    )
    if direct is None:
        _fail("The Sanaei template has no compatible direct outbound.")
    if "blocked" in tags:
        blocked = next(item for item in outbounds if isinstance(item, dict) and item.get("tag") == "blocked")
        if not _is_blackhole(blocked):
            _fail("The existing blocked outbound is not a blackhole.")
        blocked_tag = "blocked"
    elif "block" in tags:
        blocked = next(item for item in outbounds if isinstance(item, dict) and item.get("tag") == "block")
        if not _is_blackhole(blocked):
            _fail("The existing block outbound is not a blackhole.")
        blocked_tag = "block"
    else:
        blocked = {"tag": "blocked", "protocol": "blackhole", "settings": {}}
        outbounds.append(blocked)
        blocked_tag = "blocked"

    rules = routing.get("rules", [])
    if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
        _fail("The saved Xray routing rules are invalid.")
    catchall = [
        index for index, rule in enumerate(rules)
        if not _has_match(rule)
    ]
    if routing.get("finalTag") not in (None, "direct"):
        _fail("The routing finalTag is not direct; refusing to alter unrelated routing.")
    if catchall:
        for rule_index in catchall:
            rule = routing["rules"][rule_index]
            if rule.get("outboundTag") != "direct":
                _fail("The existing default route is not direct; refusing to alter unrelated routing.")
    def private_guard(rule: dict[str, Any]) -> bool:
        return (
            "geoip:private" in _values(rule, "ip")
            and rule.get("outboundTag") == blocked_tag
        )
    def torrent_guard(rule: dict[str, Any]) -> bool:
        return (
            "bittorrent" in _values(rule, "protocol")
            and rule.get("outboundTag") == blocked_tag
        )
    private_indices = [i for i, rule in enumerate(rules) if private_guard(rule)]
    torrent_indices = [i for i, rule in enumerate(rules) if torrent_guard(rule)]
    if not private_indices or not torrent_indices:
        _fail("The existing template is missing its private-IP or BitTorrent protection rule.")
    first_catchall = next(
        (i for i, rule in enumerate(rules) if not _has_match(rule)), len(rules)
    )
    if max(private_indices + torrent_indices) >= first_catchall:
        _fail("The private-IP and BitTorrent protections must precede the default route.")
    first_guard = min(private_indices + torrent_indices)
    if any(
        any(key in rule for key in ("domain", "ip", "port", "source", "protocol", "network", "sourcePort", "user", "attrs"))
        for rule in rules[:first_guard]
    ):
        _fail("A routing rule before the safety guards could bypass ads-only routing.")

    def managed_rule(rule: dict[str, Any]) -> bool:
        if rule.get("outboundTag") in {blocked_tag, "ads-egress"} or rule.get("balancerTag") == BALANCER_TAG:
            tokens = set(_values(rule, "domain")) | set(_values(rule, "ip"))
            return bool(tokens & (MANAGED_GEOSITE | MANAGED_GEOIP | LEGACY_GEOIP))
        if rule.get("outboundTag") in LEGACY_ADS_TAGS:
            tokens = set(_values(rule, "domain")) | set(_values(rule, "ip"))
            return bool(tokens & {"geosite:CATEGORY-ADS-ALL", "ext:ads_geosite.dat:CATEGORY-ADS-ALL"})
        return False

    rules[:] = [rule for rule in rules if not managed_rule(rule)]
    if catchall:
        rules[:] = [rule for rule in rules if _has_match(rule)]
    private_indices = [i for i, rule in enumerate(rules) if private_guard(rule)]
    torrent_indices = [i for i, rule in enumerate(rules) if torrent_guard(rule)]
    blocked_rules = [
        {"type": "field", "domain": [f"ext:ads_geosite.dat:{category}"], "outboundTag": blocked_tag}
        for category in (*SOCIAL_GEOSITE_CATEGORIES, TELEGRAM_GEOSITE_CATEGORY)
    ]
    blocked_rules.append(
        {
            "type": "field",
            "ip": [f"ext:ads_geoip.dat:{TELEGRAM_GEOIP_CATEGORY}"],
            "outboundTag": blocked_tag,
        }
    )
    insertion = max(private_indices + torrent_indices) + 1
    rules[insertion:insertion] = blocked_rules
    if endpoints:
        rules.insert(
            insertion + len(blocked_rules),
            {
                "type": "field",
                "domain": ["ext:ads_geosite.dat:CATEGORY-ADS-ALL"],
                "balancerTag": BALANCER_TAG,
            },
        )
    if routing.get("finalTag") is None:
        routing["finalTag"] = "direct"

    balancers = routing.setdefault("balancers", [])
    if not isinstance(balancers, list):
        _fail("The saved Xray balancers value is invalid.")
    balancers[:] = [
        item for item in balancers
        if not (isinstance(item, dict) and item.get("tag") == BALANCER_TAG)
    ]
    if endpoints:
        balancers.append(
            {
                "tag": BALANCER_TAG,
                "selector": ["ads-egress-"],
                "strategy": {"type": "random"},
            }
        )
    if outbounds[0] is not direct:
        outbounds.remove(direct)
        outbounds.insert(0, direct)
    outbounds.extend(endpoints)
    return result


def _load_template(
    db_path: Path, template_fallback: Path | None = None
) -> tuple[sqlite3.Connection, Any]:
    if db_path.is_symlink() or not db_path.is_file():
        _fail("The Sanaei database is missing or is not a regular file.")
    connection = sqlite3.connect(db_path, timeout=20)
    try:
        settings_cols = {
            row[1] for row in connection.execute("PRAGMA table_info(settings)")
        }
        if not {"key", "value"}.issubset(settings_cols):
            _fail("The Sanaei settings database schema is unsupported.")
        inbound_cols = {
            row[1] for row in connection.execute("PRAGMA table_info(inbounds)")
        }
        if not {"id", "sniffing"}.issubset(inbound_cols):
            _fail("The Sanaei inbound database schema is unsupported.")
        row = connection.execute(
            "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
        ).fetchone()
        if not row:
            if template_fallback is None:
                _fail("The Sanaei database has no Xray template.")
            _, template = _read_default_template(template_fallback)
            return connection, template
        try:
            template = json.loads(row[0])
        except (TypeError, json.JSONDecodeError):
            _fail("The Sanaei Xray template is not valid JSON.")
        return connection, template
    except Exception:
        connection.close()
        raise


def prepare_from_url_file(
    db_path: Path,
    url_file: Path,
    output: Path,
    feed_output: Path,
    template_fallback: Path | None = None,
) -> None:
    url = read_feed_url(url_file)
    feed = _read_url(url, FEED_LIMIT)
    _private_write(feed_output, feed)
    feed = feed_output.read_bytes()
    endpoints = parse_feed(feed)
    connection, template = _load_template(db_path, template_fallback)
    connection.close()
    candidate = prepare_template(template, endpoints)
    _private_write(output, (json.dumps(candidate, separators=(",", ":"), ensure_ascii=False) + "\n").encode())


def apply_template(
    db_path: Path,
    candidate_path: Path,
    template_fallback: Path | None = None,
    insert_if_missing: bool = False,
) -> int:
    try:
        candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        _fail("The candidate Xray template is unreadable or invalid.")
    if (
        not isinstance(candidate, dict)
        or not isinstance(candidate.get("outbounds"), list)
        or not isinstance(candidate.get("routing"), dict)
    ):
        _fail("The candidate Xray template is malformed.")
    connection, _ = _load_template(db_path, template_fallback)
    try:
        connection.execute("BEGIN IMMEDIATE")
        stored_template = json.dumps(
            candidate, separators=(",", ":"), ensure_ascii=False
        )
        current = connection.execute(
            "SELECT 1 FROM settings WHERE key='xrayTemplateConfig'"
        ).fetchone()
        if current and insert_if_missing:
            _fail("An Xray template appeared during bootstrap; refusing to overwrite it.")
        if current:
            result = connection.execute(
                "UPDATE settings SET value=? WHERE key='xrayTemplateConfig'",
                (stored_template,),
            )
        elif insert_if_missing and template_fallback is not None:
            result = connection.execute(
                "INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)",
                (stored_template,),
            )
        elif insert_if_missing:
            _fail("The Xray template bootstrap source is missing.")
        else:
            _fail("The Xray template disappeared before the update.")
        if result.rowcount != 1:
            _fail("The Xray template was not updated.")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(inbounds)")}
        if "sniffing" in columns:
            rows = connection.execute("SELECT id, sniffing FROM inbounds").fetchall()
            for inbound_id, raw in rows:
                try:
                    sniffing = json.loads(raw) if raw else {}
                except (TypeError, json.JSONDecodeError):
                    _fail("An inbound has invalid sniffing JSON; database changes were rolled back.")
                if not isinstance(sniffing, dict):
                    _fail("An inbound has invalid sniffing data; database changes were rolled back.")
                sniffing.update(
                    {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}
                )
                connection.execute(
                    "UPDATE inbounds SET sniffing=? WHERE id=?",
                    (json.dumps(sniffing, separators=(",", ":")), inbound_id),
                )
        connection.commit()
        return connection.total_changes
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def template_changed(
    db_path: Path, candidate_path: Path, template_fallback: Path | None = None
) -> bool:
    try:
        candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        _fail("The candidate Xray template is unreadable or invalid.")
    connection, current = _load_template(db_path, template_fallback)
    connection.close()
    return current != candidate


def backup_db(
    db_path: Path,
    backup_dir: Path,
    template_output: Path,
    template_fallback: Path | None = None,
) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(backup_dir, 0o700)
    if db_path.is_symlink() or not db_path.is_file():
        _fail("The Sanaei database cannot be backed up safely.")
    backup = backup_dir / f"x-ui-{secrets.token_hex(8)}.db"
    source = sqlite3.connect(db_path)
    target = sqlite3.connect(backup)
    try:
        source.backup(target)
        row = target.execute(
            "SELECT value FROM settings WHERE key='xrayTemplateConfig'"
        ).fetchone()
        target.commit()
        os.chmod(backup, 0o600)
        if row:
            template_bytes = row[0].encode("utf-8")
        elif template_fallback is not None:
            template_bytes, _ = _read_default_template(template_fallback)
        else:
            _fail("The Sanaei template backup could not be read.")
        _private_write(template_output, template_bytes)
    except Exception:
        try:
            backup.unlink()
        except OSError:
            pass
        raise
    finally:
        target.close()
        source.close()
    return backup


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(data):
            _fail("Downloaded geodata is truncated.")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
    _fail("Downloaded geodata has an invalid protobuf integer.")


def _encode_varint(value: int) -> bytes:
    encoded = bytearray()
    while value > 0x7F:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def _protobuf_fields(data: bytes):
    offset = 0
    while offset < len(data):
        tag, offset = _varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if number == 0:
            _fail("Downloaded geodata has an invalid protobuf field.")
        if wire == 0:
            value, offset = _varint(data, offset)
        elif wire == 1:
            end = offset + 8
            if end > len(data):
                _fail("Downloaded geodata is truncated.")
            value, offset = data[offset:end], end
        elif wire == 2:
            length, offset = _varint(data, offset)
            end = offset + length
            if end > len(data):
                _fail("Downloaded geodata is truncated.")
            value, offset = data[offset:end], end
        elif wire == 5:
            end = offset + 4
            if end > len(data):
                _fail("Downloaded geodata is truncated.")
            value, offset = data[offset:end], end
        else:
            _fail("Downloaded geodata uses an unsupported protobuf wire type.")
        yield number, wire, value


def _encode_protobuf_fields(fields: list[tuple[int, int, Any]]) -> bytes:
    encoded = bytearray()
    for number, wire, value in fields:
        encoded += _encode_varint((number << 3) | wire)
        if wire == 0:
            encoded += _encode_varint(value)
        elif wire == 1 or wire == 5:
            encoded += value
        elif wire == 2:
            encoded += _encode_varint(len(value))
            encoded += value
        else:
            _fail("Downloaded geodata uses an unsupported protobuf wire type.")
    return bytes(encoded)


def _rename_geosite_category(data: bytes, old_name: str, new_name: str) -> bytes:
    old_bytes = old_name.encode("utf-8")
    new_bytes = new_name.encode("utf-8")
    categories = _category_codes(data)
    if old_name not in categories or new_name in categories:
        _fail("Chocolate4U geosite category cannot be safely normalized.")
    renamed = 0
    records: list[tuple[int, int, Any]] = []
    for number, wire, entry in _protobuf_fields(data):
        if number == 1 and wire == 2 and isinstance(entry, bytes):
            fields = list(_protobuf_fields(entry))
            updated = []
            for field, field_wire, value in fields:
                if field == 1 and field_wire == 2 and value == old_bytes:
                    value = new_bytes
                    renamed += 1
                updated.append((field, field_wire, value))
            entry = _encode_protobuf_fields(updated)
        records.append((number, wire, entry))
    if renamed != 1:
        _fail("Chocolate4U geosite category cannot be safely normalized.")
    return _encode_protobuf_fields(records)


def _category_codes(data: bytes) -> set[str]:
    codes: set[str] = set()
    for number, wire, entry in _protobuf_fields(data):
        if number != 1 or wire != 2 or not isinstance(entry, bytes):
            _fail("Downloaded geodata has an invalid list entry.")
        fields = list(_protobuf_fields(entry))
        try:
            names = [
                item.decode("utf-8")
                for field, field_wire, item in fields
                if field == 1 and field_wire == 2 and isinstance(item, bytes)
            ]
        except UnicodeDecodeError:
            _fail("Downloaded geodata contains a non-UTF-8 category name.")
        if len(names) != 1 or not names[0] or names[0] in codes:
            _fail("Downloaded geodata has an invalid or duplicate category.")
        if not any(field == 2 and field_wire == 2 for field, field_wire, _ in fields):
            _fail("Downloaded geodata contains an empty category.")
        codes.add(names[0])
    return codes


def verify_checksum(payload: bytes, sidecar: bytes, expected: str) -> None:
    try:
        lines = [line.strip() for line in sidecar.decode("ascii").splitlines() if line.strip()]
    except UnicodeDecodeError:
        _fail("The geodata checksum file is not ASCII.")
    if len(lines) != 1:
        _fail("The geodata checksum file must contain one SHA-256 entry.")
    match = re.fullmatch(r"([0-9a-fA-F]{64})\s+[* ]?(.+)", lines[0])
    if not match or Path(match[2]).name != expected:
        _fail("The geodata checksum does not name the expected file.")
    actual = hashlib.sha256(payload).hexdigest()
    if not hmac.compare_digest(actual, match[1].lower()):
        _fail("The geodata SHA-256 checksum did not match.")


def refresh_geodata(output_dir: Path) -> None:
    site = _read_url(GEOSITE_URL, GEO_LIMIT)
    site_sum = _read_url(GEOSITE_URL + ".sha256sum", 4096)
    ip_data = _read_url(GEOIP_URL, GEO_LIMIT)
    ip_sum = _read_url(GEOIP_URL + ".sha256sum", 4096)
    verify_checksum(site, site_sum, "geosite.dat")
    verify_checksum(ip_data, ip_sum, "geoip.dat")
    site_categories = _category_codes(site)
    ip_categories = _category_codes(ip_data)
    normalized_site = {category.upper() for category in site_categories}
    normalized_ip = {category.upper() for category in ip_categories}
    required_social_ads = {
        "CATEGORY-ADS-ALL",
        *SOURCE_SOCIAL_GEOSITE_CATEGORIES,
        TELEGRAM_GEOIP_CATEGORY,
    }
    if not required_social_ads.issubset(normalized_site):
        _fail("Chocolate4U geosite data is missing a required category.")
    if TELEGRAM_GEOIP_CATEGORY not in normalized_ip:
        _fail("Chocolate4U geoip data is missing the Telegram category.")
    for source, target in zip(
        SOURCE_SOCIAL_GEOSITE_CATEGORIES, SOCIAL_GEOSITE_CATEGORIES
    ):
        if source != target:
            site = _rename_geosite_category(site, source, target)
    _private_write(output_dir / "ads_geosite.dat", site, 0o644)
    _private_write(output_dir / "ads_geoip.dat", ip_data, 0o644)


def verify_release_file(
    path: Path,
    checksum_path: Path | None,
    expected_name: str,
    sha256: str | None = None,
) -> None:
    if path.name != expected_name or path.is_symlink():
        _fail("The Sanaei release files are not safe regular files.")
    try:
        payload = path.read_bytes()
        if sha256 is not None:
            expected_digest = sha256[7:] if sha256.startswith("sha256:") else sha256
            if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_digest):
                _fail("The Sanaei release digest is invalid.")
            actual_digest = hashlib.sha256(payload).hexdigest()
            if not hmac.compare_digest(actual_digest, expected_digest.lower()):
                _fail("The Sanaei release SHA-256 digest did not match.")
        elif checksum_path is not None and not checksum_path.is_symlink():
            verify_checksum(
                payload, checksum_path.read_bytes(), expected_name
            )
        else:
            _fail("The Sanaei release checksum is missing or unsafe.")
    except OSError:
        _fail("The Sanaei release archive or checksum could not be read.")


def extract_release(archive: Path, destination: Path, architecture: str) -> None:
    if archive.is_symlink() or destination.is_symlink():
        _fail("The Sanaei extraction path is unsafe.")
    if destination.exists():
        if not destination.is_dir() or any(destination.iterdir()):
            _fail("The Sanaei extraction destination must be an empty directory.")
    else:
        destination.mkdir(parents=True, mode=0o700)
    os.chmod(destination, 0o700)
    try:
        with tarfile.open(archive, "r:gz") as source:
            members = source.getmembers()
            total_size = 0
            for member in members:
                name = member.name
                if "\\" in name:
                    _fail("The Sanaei release archive contains an unsafe path.")
                parts = tuple(part for part in name.split("/") if part not in ("", "."))
                if (
                    not parts
                    or parts[0] != "x-ui"
                    or name.startswith("/")
                    or ".." in parts
                    or member.issym()
                    or member.islnk()
                    or not (member.isdir() or member.isfile())
                ):
                    _fail("The Sanaei release archive contains an unsafe path or file type.")
                total_size += member.size
                if total_size > 512 * 1024 * 1024:
                    _fail("The Sanaei release archive exceeds the extraction limit.")
            root = destination / "x-ui"
            for member in members:
                parts = tuple(
                    part for part in member.name.split("/") if part not in ("", ".")
                )
                path = root.joinpath(*parts[1:])
                if member.isdir():
                    path.mkdir(parents=True, exist_ok=True, mode=0o755)
                else:
                    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                    stream = source.extractfile(member)
                    if stream is None:
                        _fail("The Sanaei release archive contains an unreadable file.")
                    with stream, path.open("xb") as output:
                        while chunk := stream.read(1024 * 1024):
                            output.write(chunk)
                    path.chmod(0o755 if member.mode & 0o111 else 0o644)
        required = (
            root / "x-ui",
            root / "x-ui.sh",
            root / "bin" / f"xray-linux-{architecture}",
            root / "bin" / "geoip.dat",
            root / "bin" / "geosite.dat",
            root / "x-ui.service.debian",
        )
        if not all(path.is_file() and path.stat().st_size for path in required):
            _fail("The Sanaei release archive is missing required files.")
    except (OSError, tarfile.TarError):
        _fail("The Sanaei release archive could not be extracted safely.")


def generate_panel_credentials(output: Path) -> None:
    username = secrets.token_hex(5)
    password = secrets.token_urlsafe(24)
    _private_write(
        output,
        f"XUI_USERNAME={username}\nXUI_PASSWORD={password}\n".encode("ascii"),
    )


def check_xray_compatibility(xray: Path) -> None:
    if xray.is_symlink() or not xray.is_file() or not os.access(xray, os.X_OK):
        _fail("The installed Xray binary is missing or unsafe.")
    try:
        version_result = subprocess.run(
            [str(xray), "version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        _fail("The installed Xray version could not be determined safely.")
    version_match = re.search(
        r"\bXray\s+(\d+)\.(\d+)\.(\d+)\b",
        version_result.stdout + "\n" + version_result.stderr,
    )
    if version_result.returncode != 0 or not version_match:
        _fail("The installed Xray version is unknown; refusing to alter the panel.")
    xray_version = tuple(int(part) for part in version_match.groups())
    if xray_version >= (26, 7, 11):
        _fail(
            "The installed Xray core rejects public no-TLS VLESS endpoints. "
            "Refusing to downgrade or modify this panel; use a fresh pinned "
            "Sanaei v3.4.2 install or choose a separate downgrade plan."
        )


def _validate_generated_credentials(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        _fail("The incomplete installation marker is missing or unsafe.")
    try:
        info = path.stat()
        raw = path.read_bytes()
    except OSError:
        _fail("The incomplete installation marker could not be read.")
    if os.name == "posix" and (
        info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
    ):
        _fail("The incomplete installation marker is not protected.")
    if not re.fullmatch(
        rb"XUI_USERNAME=[a-f0-9]{10}\nXUI_PASSWORD=[A-Za-z0-9_-]{32}\n", raw
    ):
        _fail("The incomplete installation marker is invalid.")


def inspect_existing(
    root: Path,
    db: Path,
    unit: Path,
    xray: Path,
    allow_missing_template: bool = False,
    credentials_path: Path | None = None,
    template_fallback: Path | None = None,
) -> bool:
    required = (root / "x-ui", root / "x-ui.sh", root / "bin")
    if root.is_symlink() or not all(path.exists() and not path.is_symlink() for path in required):
        _fail("The existing panel installation is incomplete or unsafe.")
    check_xray_compatibility(xray)
    if db.is_symlink() or not db.is_file():
        _fail("The existing Sanaei database is missing or unsafe.")
    if unit.is_symlink() or not unit.is_file():
        _fail("The existing x-ui service unit is missing or unsafe.")
    try:
        unit_data = unit.read_text(encoding="utf-8")
    except OSError:
        _fail("The existing x-ui service unit cannot be read.")
    service_users = [
        line.strip().split("=", 1)[1]
        for line in unit_data.splitlines()
        if line.strip().startswith("User=")
    ]
    if any(user not in {"", "root"} for user in service_users):
        _fail("The x-ui service must run as root to protect its database and feed secrets.")
    if not any(
        line.strip().startswith("ExecStart=") and str(root / "x-ui") in line
        for line in unit_data.splitlines()
    ):
        _fail("The service unit does not execute the expected Sanaei binary.")
    connection, template = _load_template(
        db, template_fallback if allow_missing_template else None
    )
    template_row = connection.execute(
        "SELECT 1 FROM settings WHERE key='xrayTemplateConfig'"
    ).fetchone()
    connection.close()
    if not template_row:
        if (
            not allow_missing_template
            or credentials_path is None
            or template_fallback is None
        ):
            _fail("The existing Sanaei database has no Xray template.")
        _validate_generated_credentials(credentials_path)
        _read_default_template(template_fallback)
        return True
    if not isinstance(template, dict):
        _fail("The existing Sanaei Xray template is invalid.")
    if not any(
        isinstance(item, dict) and item.get("tag") == "direct" and item.get("protocol") == "freedom"
        for item in template.get("outbounds", [])
    ):
        _fail("The existing Sanaei Xray template is not compatible.")
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prompt = subparsers.add_parser("prompt-feed")
    prompt.add_argument("--output", type=Path, required=True)
    init_catalog = subparsers.add_parser("initialize-feed-catalog")
    init_catalog.add_argument("--url-file", type=Path, required=True)
    init_catalog.add_argument("--output", type=Path, required=True)
    init_empty_catalog = subparsers.add_parser("initialize-empty-feed-catalog")
    init_empty_catalog.add_argument("--output", type=Path, required=True)
    feed_count = subparsers.add_parser("feed-count")
    feed_count.add_argument("--catalog", type=Path, required=True)
    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--db", type=Path, required=True)
    feed_source = prepare.add_mutually_exclusive_group(required=True)
    feed_source.add_argument("--url-file", type=Path)
    feed_source.add_argument("--feeds-file", type=Path)
    prepare.add_argument("--output", type=Path, required=True)
    prepare.add_argument("--feed-output", type=Path, required=True)
    prepare.add_argument("--template-fallback", type=Path)
    apply = subparsers.add_parser("apply")
    apply.add_argument("--db", type=Path, required=True)
    apply.add_argument("--candidate", type=Path, required=True)
    apply.add_argument("--template-fallback", type=Path)
    apply.add_argument("--insert-if-missing", action="store_true")
    backup = subparsers.add_parser("backup-db")
    backup.add_argument("--db", type=Path, required=True)
    backup.add_argument("--backup-dir", type=Path, required=True)
    backup.add_argument("--template-output", type=Path, required=True)
    backup.add_argument("--template-fallback", type=Path)
    geo = subparsers.add_parser("refresh-geodata")
    geo.add_argument("--output-dir", type=Path, required=True)
    inspect = subparsers.add_parser("inspect-existing")
    inspect.add_argument("--root", type=Path, required=True)
    inspect.add_argument("--db", type=Path, required=True)
    inspect.add_argument("--unit", type=Path, required=True)
    inspect.add_argument("--xray", type=Path, required=True)
    inspect.add_argument("--allow-missing-template", action="store_true")
    inspect.add_argument("--credentials", type=Path)
    inspect.add_argument("--template-fallback", type=Path)
    compare = subparsers.add_parser("template-changed")
    compare.add_argument("--db", type=Path, required=True)
    compare.add_argument("--candidate", type=Path, required=True)
    compare.add_argument("--template-fallback", type=Path)
    verify = subparsers.add_parser("verify-release")
    verify.add_argument("--file", type=Path, required=True)
    checksum_source = verify.add_mutually_exclusive_group(required=True)
    checksum_source.add_argument("--checksum", type=Path)
    checksum_source.add_argument("--sha256")
    verify.add_argument("--name", required=True)
    extract = subparsers.add_parser("extract-release")
    extract.add_argument("--archive", type=Path, required=True)
    extract.add_argument("--destination", type=Path, required=True)
    extract.add_argument("--arch", required=True)
    credentials = subparsers.add_parser("panel-credentials")
    credentials.add_argument("--output", type=Path, required=True)
    default_template = subparsers.add_parser("verify-default-template")
    default_template.add_argument("--file", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "prompt-feed":
            prompt_feed(args.output)
        elif args.command == "initialize-feed-catalog":
            initialize_feed_catalog(args.url_file, args.output)
            print("Validated the initial feed and created the protected catalog.")
        elif args.command == "initialize-empty-feed-catalog":
            initialize_empty_feed_catalog(args.output)
            print("Created the protected empty feed catalog.")
        elif args.command == "feed-count":
            print(len(read_feed_catalog(args.catalog, allow_missing=True)))
        elif args.command == "prepare":
            if args.feeds_file is not None:
                prepare_from_feed_catalog(
                    args.db, args.feeds_file, args.output, args.feed_output,
                    args.template_fallback,
                )
            else:
                prepare_from_url_file(
                    args.db,
                    args.url_file,
                    args.output,
                    args.feed_output,
                    args.template_fallback,
                )
        elif args.command == "apply":
            print(
                f"Updated {apply_template(args.db, args.candidate, args.template_fallback, args.insert_if_missing)} database rows."
            )
        elif args.command == "backup-db":
            backup = backup_db(
                args.db,
                args.backup_dir,
                args.template_output,
                args.template_fallback,
            )
            print(backup)
        elif args.command == "refresh-geodata":
            refresh_geodata(args.output_dir)
            print("Verified Chocolate4U geodata is ready.")
        elif args.command == "template-changed":
            print(
                "changed"
                if template_changed(args.db, args.candidate, args.template_fallback)
                else "unchanged"
            )
        elif args.command == "verify-release":
            verify_release_file(args.file, args.checksum, args.name, args.sha256)
        elif args.command == "extract-release":
            extract_release(args.archive, args.destination, args.arch)
        elif args.command == "panel-credentials":
            generate_panel_credentials(args.output)
        elif args.command == "verify-default-template":
            _read_default_template(args.file)
            print("Verified pinned Sanaei default template.")
        else:
            partial = inspect_existing(
                args.root,
                args.db,
                args.unit,
                args.xray,
                args.allow_missing_template,
                args.credentials,
                args.template_fallback,
            )
            print(
                "Resumable partial Fragment Ads installation detected."
                if partial
                else "Compatible Sanaei installation detected."
            )
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as exc:
        print(f"ERROR: Operation failed ({type(exc).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
