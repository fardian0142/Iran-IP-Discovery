import asyncio
import ipaddress
import json
import math
import socket
import ssl
import time
from collections import defaultdict
from pathlib import Path


PROTOCOLS = ("http", "https", "socks4", "socks5")
USER_AGENT = "Arista-IP-Discovery/1.0"
MAX_RESPONSE_HEADER = 16384
READ_CHUNK_SIZE = 16384
MAX_FAILURE_SAMPLES = 100


class ProbeFailure(Exception):
    def __init__(self, stage, reason="", details=None):
        self.stage = stage
        self.reason = str(reason or stage)
        self.details = details if isinstance(details, dict) else {}
        super().__init__(self.reason)


def exception_details(exc):
    return {
        "exception": type(exc).__name__,
        "message": str(exc)[:500]
    }


def tls_session_details(ssl_object):
    if ssl_object is None:
        return {}

    try:
        cipher = ssl_object.cipher()
    except Exception:
        cipher = None

    try:
        version = ssl_object.version()
    except Exception:
        version = None

    try:
        alpn = ssl_object.selected_alpn_protocol()
    except Exception:
        alpn = None

    try:
        session_reused = ssl_object.session_reused
    except Exception:
        session_reused = None

    return {
        "tls_version": version,
        "cipher": cipher[0] if cipher else None,
        "cipher_protocol": cipher[1] if cipher else None,
        "cipher_bits": cipher[2] if cipher else None,
        "alpn": alpn,
        "session_reused": session_reused
    }


def normalize_sni_hosts(values):
    if values is None:
        return []

    if isinstance(values, str):
        values = [values]

    if not isinstance(values, (list, tuple)):
        raise ValueError("proxy_scan_sni_hosts must be a list")

    hosts = []
    seen = set()

    for value in values:
        if not isinstance(value, str):
            raise ValueError("SNI hosts must be strings")

        host = value.strip().rstrip(".")

        if not host:
            continue

        if (
            any(char in host for char in "/:@?#")
            or any(char.isspace() for char in host)
        ):
            raise ValueError(f"Invalid SNI hostname: {value}")

        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError(f"Invalid SNI hostname: {value}") from exc

        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("SNI hosts must be DNS names, not IP addresses")

        if len(host) > 253:
            raise ValueError(f"Invalid SNI hostname: {value}")

        labels = host.split(".")

        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(char.isalnum() or char == "-" for char in label)
            for label in labels
        ):
            raise ValueError(f"Invalid SNI hostname: {value}")

        if host not in seen:
            hosts.append(host)
            seen.add(host)

    return hosts


def normalize_settings(config=None):
    config = config if isinstance(config, dict) else {}

    http_forward_enabled = config.get(
        "proxy_scan_http_forward_enabled", True
    )
    socks4_fallback = config.get(
        "proxy_scan_socks4_classic_fallback_enabled", True
    )
    verify_target_tls = config.get(
        "proxy_scan_verify_target_tls", True
    )

    for key, value in (
        ("http_forward_enabled", http_forward_enabled),
        ("socks4_classic_fallback_enabled", socks4_fallback),
        ("verify_target_tls", verify_target_tls)
    ):
        if not isinstance(value, bool):
            raise ValueError(f"{key} must be a boolean")

    max_header = config.get(
        "proxy_scan_max_response_header_bytes",
        MAX_RESPONSE_HEADER
    )
    read_chunk = config.get(
        "proxy_scan_read_chunk_size",
        READ_CHUNK_SIZE
    )

    for key, value in (
        ("max_response_header_bytes", max_header),
        ("read_chunk_size", read_chunk)
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 1024 <= value <= 1048576
        ):
            raise ValueError(
                f"{key} must be an integer between 1024 and 1048576"
            )

    protocol_timeout = config.get(
        "proxy_scan_protocol_timeout_seconds"
    )

    if protocol_timeout is not None:
        if (
            not isinstance(protocol_timeout, (int, float))
            or isinstance(protocol_timeout, bool)
            or not math.isfinite(protocol_timeout)
            or protocol_timeout <= 0
        ):
            raise ValueError(
                "proxy_scan_protocol_timeout_seconds must be positive"
            )

        protocol_timeout = float(protocol_timeout)

    username = config.get("proxy_scan_socks5_username", "")
    password = config.get("proxy_scan_socks5_password", "")

    if not isinstance(username, str) or not isinstance(password, str):
        raise ValueError("SOCKS5 credentials must be strings")

    try:
        username_bytes = username.encode("utf-8")
        password_bytes = password.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError("Invalid SOCKS5 credentials encoding") from exc

    if bool(username_bytes) != bool(password_bytes):
        raise ValueError(
            "SOCKS5 username and password must both be provided"
        )

    if len(username_bytes) > 255 or len(password_bytes) > 255:
        raise ValueError(
            "SOCKS5 username and password must not exceed 255 bytes"
        )

    return {
        "http_forward_enabled": http_forward_enabled,
        "socks4_classic_fallback_enabled": socks4_fallback,
        "verify_target_tls": verify_target_tls,
        "max_response_header_bytes": max_header,
        "read_chunk_size": read_chunk,
        "sni_hosts": normalize_sni_hosts(
            config.get("proxy_scan_sni_hosts", [])
        ),
        "protocol_timeout_seconds": protocol_timeout,
        "socks5_username": username,
        "socks5_password": password,
        "socks5_credentials_configured": bool(username_bytes)
    }


class TLSChannel:
    def __init__(
        self,
        reader,
        writer,
        context,
        server_hostname,
        timeout,
        read_chunk_size=READ_CHUNK_SIZE,
        max_response_header_bytes=MAX_RESPONSE_HEADER
    ):
        self.reader = reader
        self.writer = writer
        self.timeout = timeout
        self.read_chunk_size = read_chunk_size
        self.max_response_header_bytes = max_response_header_bytes
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.ssl_object = context.wrap_bio(
            self.incoming,
            self.outgoing,
            server_side=False,
            server_hostname=server_hostname
        )
        self.buffer = bytearray()
        self.eof_received = False
        self.tls_diagnostics = {}

    async def flush(self):
        while self.outgoing.pending:
            data = self.outgoing.read()

            if not data:
                break

            self.writer.write(data)

            await asyncio.wait_for(
                self.writer.drain(),
                timeout=self.timeout
            )

    async def receive(self):
        if self.eof_received:
            return False

        data = await asyncio.wait_for(
            self.reader.read(self.read_chunk_size),
            timeout=self.timeout
        )

        if not data:
            self.eof_received = True
            self.incoming.write_eof()
            return False

        self.incoming.write(data)
        return True

    async def handshake(self):
        while True:
            try:
                self.ssl_object.do_handshake()
                await self.flush()
                self.tls_diagnostics = tls_session_details(
                    self.ssl_object
                )
                return

            except ssl.SSLWantReadError:
                await self.flush()

                if not await self.receive():
                    raise ProbeFailure(
                        "target_tls",
                        "Connection closed during TLS handshake"
                    )

            except ssl.SSLWantWriteError:
                await self.flush()

    async def write(self, data):
        view = memoryview(data)

        while view:
            try:
                written = self.ssl_object.write(view)

                if written <= 0:
                    raise ProbeFailure(
                        "target_tls",
                        "TLS write returned no progress"
                    )

                view = view[written:]

            except ssl.SSLWantReadError:
                await self.flush()

                if not await self.receive():
                    raise ProbeFailure(
                        "target_tls",
                        "Connection closed during TLS write"
                    )

            except ssl.SSLWantWriteError:
                await self.flush()

            await self.flush()

    async def read(self, size=None):
        size = size or self.read_chunk_size

        while True:
            try:
                data = self.ssl_object.read(size)
                await self.flush()
                return data

            except ssl.SSLWantReadError:
                await self.flush()

                if not await self.receive():
                    try:
                        return self.ssl_object.read(size)
                    except (
                        ssl.SSLWantReadError,
                        ssl.SSLWantWriteError,
                        ssl.SSLZeroReturnError,
                        ssl.SSLEOFError
                    ):
                        return b""

            except ssl.SSLWantWriteError:
                await self.flush()

            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    async def readuntil(self, separator=b"\r\n\r\n", limit=None):
        limit = limit or self.max_response_header_bytes

        while True:
            position = self.buffer.find(separator)

            if position >= 0:
                end = position + len(separator)

                if end > limit:
                    raise ProbeFailure(
                        "http_response",
                        "HTTP response header exceeds limit"
                    )

                result = bytes(self.buffer[:end])
                del self.buffer[:end]
                return result

            if len(self.buffer) >= limit:
                raise ProbeFailure(
                    "http_response",
                    "HTTP response header exceeds limit"
                )

            remaining = limit - len(self.buffer)
            data = await self.read(
                min(self.read_chunk_size, remaining)
            )

            if not data:
                raise ProbeFailure(
                    "http_response",
                    "Connection closed before HTTP headers completed"
                )

            self.buffer.extend(data)


def build_tls_context(verify=True):
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        context.set_alpn_protocols(["http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass

    return context


def normalize_port(value, default):
    if value is None:
        value = default

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 1 <= value <= 65535
    ):
        raise ValueError("Invalid port")

    return value


def normalize_targets(validation_targets):
    if not isinstance(validation_targets, (list, tuple)):
        raise ValueError("validation_targets must be a list")

    targets = []
    seen = set()

    for index, item in enumerate(validation_targets):
        if not isinstance(item, dict):
            continue

        host = item.get("host", "")
        path = item.get("path", "/")
        proxy_sni = item.get("proxy_sni", "")
        priority = item.get("priority", index)

        if not all(
            isinstance(value, str)
            for value in (host, path, proxy_sni)
        ):
            continue

        if (
            not isinstance(priority, (int, float))
            or isinstance(priority, bool)
            or not math.isfinite(priority)
        ):
            priority = index

        host = host.strip().rstrip(".")
        path = path.strip()
        proxy_sni = proxy_sni.strip()

        if not host:
            continue

        if (
            any(char in host for char in "/:@?#")
            or any(char.isspace() for char in host)
            or any(char in proxy_sni for char in "/:@?#")
            or any(char.isspace() for char in proxy_sni)
        ):
            continue

        try:
            port = normalize_port(item.get("port"), 443)
            http_port = normalize_port(item.get("http_port"), 80)
            host = host.encode("idna").decode("ascii").lower()

            if proxy_sni:
                proxy_sni = proxy_sni.encode(
                    "idna"
                ).decode("ascii").lower()

                try:
                    ipaddress.ip_address(proxy_sni)
                except ValueError:
                    pass
                else:
                    continue

        except (ValueError, UnicodeError):
            continue

        if not path:
            path = "/"

        if not path.startswith("/"):
            path = "/" + path

        if (
            any(ord(char) <= 32 or ord(char) >= 127 for char in path)
            or "\\" in path
        ):
            continue

        key = (host, port, http_port, path, proxy_sni)

        if key in seen:
            continue

        seen.add(key)

        targets.append({
            "host": host,
            "port": port,
            "http_port": http_port,
            "path": path,
            "proxy_sni": proxy_sni or None,
            "priority": priority
        })

    if not targets:
        raise ValueError("No valid validation targets configured")

    targets.sort(key=lambda item: item["priority"])

    for target in targets:
        target.pop("priority", None)

    return targets


def parse_endpoint(endpoint):
    if isinstance(endpoint, dict):
        ip = endpoint.get("ip")
        port = endpoint.get("port")

        if ip is None or port is None:
            return None

        endpoint = f"{ip}:{port}"

    elif isinstance(endpoint, (tuple, list)) and len(endpoint) == 2:
        endpoint = f"{endpoint[0]}:{endpoint[1]}"

    if not isinstance(endpoint, str):
        return None

    try:
        ip_text, port_text = endpoint.strip().rsplit(":", 1)
        ip = str(ipaddress.IPv4Address(ip_text))

        if not port_text.isdigit():
            return None

        port = int(port_text)

        if not 1 <= port <= 65535:
            return None

        return ip, port

    except (ValueError, TypeError):
        return None


def _normalize_endpoint_collection(values):
    parsed = set()

    if isinstance(values, (str, bytes, dict)):
        values = [values]

    if not isinstance(values, (list, tuple, set)):
        return parsed

    for endpoint in values:
        item = parse_endpoint(endpoint)

        if item is not None:
            parsed.add(item)

    return parsed


def normalize_candidate_sets(tcp_candidates):
    protocol_endpoints = {
        protocol: set()
        for protocol in PROTOCOLS
    }

    if isinstance(tcp_candidates, dict):
        raw_protocol_candidates = tcp_candidates.get(
            "protocol_candidates"
        )

        if isinstance(raw_protocol_candidates, dict):
            for protocol in PROTOCOLS:
                values = raw_protocol_candidates.get(protocol)

                if values is None:
                    values = raw_protocol_candidates.get(
                        protocol.upper()
                    )

                protocol_endpoints[protocol] = (
                    _normalize_endpoint_collection(values)
                )

            return protocol_endpoints

        protocol_keys_present = any(
            protocol in tcp_candidates
            or protocol.upper() in tcp_candidates
            for protocol in PROTOCOLS
        )

        if protocol_keys_present:
            for protocol in PROTOCOLS:
                values = tcp_candidates.get(protocol)

                if values is None:
                    values = tcp_candidates.get(
                        protocol.upper()
                    )

                protocol_endpoints[protocol] = (
                    _normalize_endpoint_collection(values)
                )

            return protocol_endpoints

        raw_candidates = tcp_candidates.get("candidates")

        if raw_candidates is None:
            raw_candidates = tcp_candidates.get("endpoints")

        common_endpoints = _normalize_endpoint_collection(
            raw_candidates
        )

    else:
        common_endpoints = _normalize_endpoint_collection(
            tcp_candidates
        )

    return {
        protocol: set(common_endpoints)
        for protocol in PROTOCOLS
    }


async def open_connection(
    ip,
    port,
    timeout,
    use_tls=False,
    server_hostname=None,
    max_response_header_bytes=MAX_RESPONSE_HEADER,
    tls_diagnostics=None
):
    started = time.monotonic()

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                ip,
                port,
                limit=max_response_header_bytes
            ),
            timeout=timeout
        )

    except asyncio.CancelledError:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "tcp_connect",
            "TCP connection timeout",
            {
                **exception_details(exc),
                "tcp_duration_ms": round(
                    (time.monotonic() - started) * 1000,
                    2
                )
            }
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "tcp_connect",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            {
                **exception_details(exc),
                "tcp_duration_ms": round(
                    (time.monotonic() - started) * 1000,
                    2
                )
            }
        ) from exc

    tcp_duration = round(
        (time.monotonic() - started) * 1000,
        2
    )

    if tls_diagnostics is not None:
        tls_diagnostics.update({
            "tcp_duration_ms": tcp_duration,
            "proxy_tls": bool(use_tls),
            "sni": server_hostname if use_tls else None
        })

    if not use_tls:
        return reader, writer

    tls_started = time.monotonic()

    try:
        context = build_tls_context(verify=False)

        await asyncio.wait_for(
            writer.start_tls(
                context,
                server_hostname=server_hostname or ip,
                ssl_handshake_timeout=timeout
            ),
            timeout=timeout + 0.5
        )

        tls_duration = round(
            (time.monotonic() - tls_started) * 1000,
            2
        )

        ssl_object = writer.get_extra_info("ssl_object")

        if tls_diagnostics is not None:
            tls_diagnostics.update({
                "tls_duration_ms": tls_duration,
                **tls_session_details(ssl_object)
            })

        return reader, writer

    except asyncio.CancelledError:
        await close_connection(writer)
        raise

    except asyncio.TimeoutError as exc:
        tls_duration = round(
            (time.monotonic() - tls_started) * 1000,
            2
        )
        await close_connection(writer)
        raise ProbeFailure(
            "proxy_tls_handshake",
            "HTTPS proxy TLS handshake timeout",
            {
                **exception_details(exc),
                "sni": server_hostname,
                "tcp_duration_ms": tcp_duration,
                "tls_duration_ms": tls_duration
            }
        ) from exc

    except Exception as exc:
        tls_duration = round(
            (time.monotonic() - tls_started) * 1000,
            2
        )
        await close_connection(writer)
        raise ProbeFailure(
            "proxy_tls_handshake",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            {
                **exception_details(exc),
                "sni": server_hostname,
                "tcp_duration_ms": tcp_duration,
                "tls_duration_ms": tls_duration
            }
        ) from exc


async def close_connection(writer):
    if writer is None:
        return

    try:
        writer.close()
        await asyncio.wait_for(
            writer.wait_closed(),
            timeout=1.0
        )

    except asyncio.CancelledError:
        try:
            writer.transport.abort()
        except Exception:
            pass
        raise

    except Exception:
        try:
            transport = writer.transport

            if transport is not None:
                transport.abort()
        except Exception:
            pass


def parse_http_status(response):
    first_line = response.split(b"\r\n", 1)[0]

    try:
        parts = first_line.decode("latin-1").split()

        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            raise ProbeFailure(
                "http_response",
                "Invalid HTTP status line"
            )

        status_text = parts[1]

        if len(status_text) != 3 or not status_text.isdigit():
            raise ProbeFailure(
                "http_response",
                "Invalid HTTP status code"
            )

        status_code = int(status_text)

        if not 100 <= status_code <= 599:
            raise ProbeFailure(
                "http_response",
                "Invalid HTTP status code"
            )

        return status_code

    except ProbeFailure:
        raise

    except (ValueError, UnicodeError) as exc:
        raise ProbeFailure(
            "http_response",
            "Unable to parse HTTP status"
        ) from exc


def parse_http_headers(response):
    lines = response.split(b"\r\n")

    if not lines:
        return {}

    headers = {}

    for line in lines[1:]:
        if not line:
            break

        if line[:1] in (b" ", b"\t"):
            continue

        if b":" not in line:
            continue

        name, value = line.split(b":", 1)

        try:
            key = name.decode("latin-1").strip().lower()
            text_value = value.decode("latin-1").strip()
        except UnicodeError:
            continue

        if key:
            headers.setdefault(key, []).append(text_value)

    return headers


async def read_http_response_details(
    reader,
    timeout,
    failure_stage="http_response",
    max_response_header_bytes=MAX_RESPONSE_HEADER
):
    while True:
        try:
            response = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"),
                timeout=timeout
            )

        except asyncio.CancelledError:
            raise

        except asyncio.TimeoutError as exc:
            raise ProbeFailure(
                failure_stage,
                "HTTP header read timeout",
                exception_details(exc)
            ) from exc

        except asyncio.LimitOverrunError as exc:
            raise ProbeFailure(
                failure_stage,
                "HTTP response header exceeds limit",
                exception_details(exc)
            ) from exc

        except asyncio.IncompleteReadError as exc:
            raise ProbeFailure(
                failure_stage,
                "Incomplete HTTP response",
                exception_details(exc)
            ) from exc

        if len(response) > max_response_header_bytes:
            raise ProbeFailure(
                failure_stage,
                "HTTP response header exceeds limit"
            )

        try:
            status_code = parse_http_status(response)
        except ProbeFailure as exc:
            raise ProbeFailure(
                failure_stage,
                exc.reason
            ) from exc

        if 100 <= status_code < 200 and status_code != 101:
            continue

        headers = parse_http_headers(response)

        return status_code, headers


async def read_http_response(
    reader,
    timeout,
    failure_stage="http_response",
    max_response_header_bytes=MAX_RESPONSE_HEADER
):
    status_code, _ = await read_http_response_details(
        reader,
        timeout,
        failure_stage,
        max_response_header_bytes
    )
    return status_code


async def read_tls_http_response(channel, timeout):
    while True:
        try:
            response = await asyncio.wait_for(
                channel.readuntil(
                    b"\r\n\r\n",
                    channel.max_response_header_bytes
                ),
                timeout=timeout
            )

        except asyncio.CancelledError:
            raise

        except asyncio.TimeoutError as exc:
            raise ProbeFailure(
                "http_response",
                "Target HTTP response timeout",
                exception_details(exc)
            ) from exc

        except ProbeFailure:
            raise

        except Exception as exc:
            raise ProbeFailure(
                "http_response",
                f"{type(exc).__name__}: {str(exc)[:300]}",
                exception_details(exc)
            ) from exc

        status_code = parse_http_status(response)

        if 100 <= status_code < 200 and status_code != 101:
            continue

        return status_code


async def establish_tls_tunnel(
    reader,
    writer,
    target,
    timeout,
    settings
):
    context = build_tls_context(
        verify=settings["verify_target_tls"]
    )

    channel = TLSChannel(
        reader,
        writer,
        context,
        target["host"],
        timeout,
        read_chunk_size=settings["read_chunk_size"],
        max_response_header_bytes=settings[
            "max_response_header_bytes"
        ]
    )

    started = time.monotonic()

    try:
        await asyncio.wait_for(
            channel.handshake(),
            timeout=timeout + 0.5
        )

        channel.tls_diagnostics["handshake_duration_ms"] = round(
            (time.monotonic() - started) * 1000,
            2
        )

    except asyncio.CancelledError:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "target_tls",
            "Target TLS handshake timeout",
            {
                **exception_details(exc),
                "target_host": target["host"],
                "target_port": target["port"],
                "verify_target_tls": settings["verify_target_tls"],
                "handshake_duration_ms": round(
                    (time.monotonic() - started) * 1000,
                    2
                )
            }
        ) from exc

    except ProbeFailure as exc:
        details = dict(exc.details)
        details.update({
            "target_host": target["host"],
            "target_port": target["port"],
            "verify_target_tls": settings["verify_target_tls"],
            "handshake_duration_ms": round(
                (time.monotonic() - started) * 1000,
                2
            )
        })
        raise ProbeFailure(
            "target_tls",
            exc.reason,
            details
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "target_tls",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            {
                **exception_details(exc),
                "target_host": target["host"],
                "target_port": target["port"],
                "verify_target_tls": settings["verify_target_tls"],
                "handshake_duration_ms": round(
                    (time.monotonic() - started) * 1000,
                    2
                )
            }
        ) from exc

    return channel


async def validate_https_response(channel, target, timeout):
    authority = target["host"]

    if target["port"] != 443:
        authority = f"{authority}:{target['port']}"

    request = (
        f"GET {target['path']} HTTP/1.1\r\n"
        f"Host: {authority}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")

    try:
        await asyncio.wait_for(
            channel.write(request),
            timeout=timeout
        )

        return await read_tls_http_response(
            channel,
            timeout
        )

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "http_response",
            "Target HTTP response timeout",
            exception_details(exc)
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "http_response",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            exception_details(exc)
        ) from exc


def is_valid_forward_proxy_response(status_code, headers):
    if 200 <= status_code < 400:
        return True

    proxy_headers = (
        "via",
        "x-squid-error",
        "proxy-agent",
        "proxy-authenticate",
        "x-bluecoat-via",
        "x-proxy-id"
    )

    has_proxy_evidence = any(
        name in headers
        for name in proxy_headers
    )

    return status_code in (403, 429) and has_proxy_evidence


async def validate_http_proxy_response(
    reader,
    writer,
    target,
    timeout,
    settings
):
    port = target["http_port"]
    host = target["host"]
    authority = host if port == 80 else f"{host}:{port}"
    url = f"http://{authority}{target['path']}"

    request = (
        f"GET {url} HTTP/1.1\r\n"
        f"Host: {authority}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")

    try:
        writer.write(request)

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        status_code, headers = await read_http_response_details(
            reader,
            timeout,
            failure_stage="http_response",
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ]
        )

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "http_response",
            "HTTP proxy request timeout",
            exception_details(exc)
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "http_response",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            exception_details(exc)
        ) from exc

    header_summary = {
        key: values[:3]
        for key, values in headers.items()
    }

    if status_code == 407:
        raise ProbeFailure(
            "authentication_required",
            "HTTP proxy requires authentication",
            {
                "response_type": "http_forward",
                "response_status": status_code,
                "response_headers": header_summary
            }
        )

    if not is_valid_forward_proxy_response(status_code, headers):
        raise ProbeFailure(
            "http_forward_response",
            f"HTTP forward response rejected: {status_code}",
            {
                "response_type": "http_forward",
                "response_status": status_code,
                "response_headers": header_summary
            }
        )

    return status_code


def get_proxy_sni_candidates(target, settings):
    candidates = []

    for host in settings["sni_hosts"]:
        if host not in candidates:
            candidates.append(host)

    legacy_sni = target.get("proxy_sni")

    if legacy_sni and legacy_sni not in candidates:
        candidates.append(legacy_sni)

    if target["host"] not in candidates:
        candidates.append(target["host"])

    return candidates


async def _probe_http_connect_once(
    ip,
    port,
    target,
    timeout,
    settings,
    use_tls=False,
    proxy_sni=None
):
    writer = None
    stage = "proxy_handshake"
    proxy_tls_diagnostics = {}
    connect_status = None
    header_summary = {}
    proxy_handshake_valid = False
    proxy_handshake_details = None

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout,
            use_tls=use_tls,
            server_hostname=proxy_sni or target["host"],
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ],
            tls_diagnostics=proxy_tls_diagnostics
        )

        destination = f"{target['host']}:{target['port']}"

        request = (
            f"CONNECT {destination} HTTP/1.1\r\n"
            f"Host: {destination}\r\n"
            "Proxy-Connection: Keep-Alive\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "\r\n"
        ).encode("ascii")

        writer.write(request)

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        stage = "connect_tunnel"

        connect_status, connect_headers = await read_http_response_details(
            reader,
            timeout,
            failure_stage="connect_tunnel",
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ]
        )

        header_summary = {
            key: values[:3]
            for key, values in connect_headers.items()
        }

        if connect_status == 407:
            raise ProbeFailure(
                "authentication_required",
                "HTTP CONNECT proxy requires authentication",
                {
                    "connect_status": connect_status,
                    "connect_headers": header_summary,
                    "proxy_sni": proxy_sni,
                    "proxy_tls": proxy_tls_diagnostics
                }
            )

        if not 200 <= connect_status < 300:
            raise ProbeFailure(
                "connect_tunnel",
                f"CONNECT status {connect_status}",
                {
                    "connect_status": connect_status,
                    "connect_headers": header_summary,
                    "proxy_sni": proxy_sni,
                    "proxy_tls": proxy_tls_diagnostics
                }
            )

        proxy_handshake_valid = True
        proxy_handshake_details = {
            "method": "HTTP CONNECT",
            "status": connect_status,
            "headers": header_summary,
            "proxy_tls": proxy_tls_diagnostics
        }

        stage = "target_tls"

        channel = await establish_tls_tunnel(
            reader,
            writer,
            target,
            timeout,
            settings
        )

        stage = "http_response"

        response_status = await validate_https_response(
            channel,
            target,
            timeout
        )

        result = {
            "ip": ip,
            "port": port,
            "protocol": "https" if use_tls else "http",
            "status": "valid",
            "method": "CONNECT",
            "connect_status": connect_status,
            "connect_headers": header_summary,
            "response_status": response_status,
            "target": target,
            "proxy_handshake": proxy_handshake_details,
            "target_tls": channel.tls_diagnostics
        }

        if use_tls:
            result["proxy_sni"] = proxy_sni

        return result

    except asyncio.CancelledError:
        raise

    except ProbeFailure as exc:
        details = dict(exc.details)

        if use_tls:
            details.setdefault("proxy_sni", proxy_sni)
            details.setdefault("proxy_tls", proxy_tls_diagnostics)

        if connect_status is not None:
            details.setdefault("connect_status", connect_status)
            details.setdefault("connect_headers", header_summary)

        if proxy_handshake_valid:
            details.setdefault(
                "proxy_handshake",
                proxy_handshake_details
            )

        raise ProbeFailure(
            exc.stage,
            exc.reason,
            details
        ) from exc

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            stage,
            "Operation timeout",
            {
                **exception_details(exc),
                "proxy_sni": proxy_sni,
                "proxy_tls": proxy_tls_diagnostics,
                "connect_status": connect_status,
                "connect_headers": header_summary
            }
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            stage,
            f"{type(exc).__name__}: {str(exc)[:300]}",
            {
                **exception_details(exc),
                "proxy_sni": proxy_sni,
                "proxy_tls": proxy_tls_diagnostics,
                "connect_status": connect_status,
                "connect_headers": header_summary
            }
        ) from exc

    finally:
        await close_connection(writer)


async def _probe_http_connect(
    ip,
    port,
    target,
    timeout,
    settings,
    use_tls=False
):
    if not use_tls:
        return await _probe_http_connect_once(
            ip,
            port,
            target,
            timeout,
            settings
        )

    sni_candidates = get_proxy_sni_candidates(
        target,
        settings
    )

    failures = []

    for proxy_sni in sni_candidates:
        try:
            return await _probe_http_connect_once(
                ip,
                port,
                target,
                timeout,
                settings,
                use_tls=True,
                proxy_sni=proxy_sni
            )

        except asyncio.CancelledError:
            raise

        except ProbeFailure as exc:
            failures.append({
                "sni": proxy_sni,
                "stage": exc.stage,
                "reason": exc.reason,
                "details": exc.details
            })

            if exc.stage not in (
                "proxy_tls_handshake",
                "connect_tunnel",
                "proxy_handshake"
            ):
                raise

    if failures:
        last_failure = failures[-1]
        reasons = "; ".join(
            f"{item['sni']}: {item['reason']}"
            for item in failures
        )

        raise ProbeFailure(
            last_failure["stage"],
            f"All HTTPS proxy SNI attempts failed: {reasons}",
            {
                "sni_attempts": failures,
                "sni_candidates": sni_candidates
            }
        )

    raise ProbeFailure(
        "proxy_tls_handshake",
        "No HTTPS proxy SNI candidates available"
    )


async def _probe_http_forward(
    ip,
    port,
    target,
    timeout,
    settings
):
    writer = None

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout,
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ]
        )

        response_status = await validate_http_proxy_response(
            reader,
            writer,
            target,
            timeout,
            settings
        )

        return {
            "ip": ip,
            "port": port,
            "protocol": "http",
            "status": "valid",
            "method": "GET",
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "http_response",
            "HTTP proxy request timeout",
            exception_details(exc)
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "http_response",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            exception_details(exc)
        ) from exc

    finally:
        await close_connection(writer)


async def _probe_http(
    ip,
    port,
    target,
    timeout,
    settings,
    use_tls=False
):
    try:
        return await _probe_http_connect(
            ip,
            port,
            target,
            timeout,
            settings,
            use_tls=use_tls
        )

    except asyncio.CancelledError:
        raise

    except ProbeFailure as connect_failure:
        fallback_stages = {
            "proxy_handshake",
            "connect_tunnel"
        }

        if (
            use_tls
            or not settings["http_forward_enabled"]
            or connect_failure.stage not in fallback_stages
        ):
            raise

        try:
            return await _probe_http_forward(
                ip,
                port,
                target,
                timeout,
                settings
            )

        except asyncio.CancelledError:
            raise

        except ProbeFailure as forward_failure:
            if forward_failure.stage == "authentication_required":
                raise

            raise ProbeFailure(
                forward_failure.stage,
                (
                    f"CONNECT failed: {connect_failure.reason}; "
                    f"HTTP GET failed: {forward_failure.reason}"
                ),
                {
                    "connect_failure": {
                        "stage": connect_failure.stage,
                        "reason": connect_failure.reason,
                        "details": connect_failure.details
                    },
                    "forward_failure": {
                        "stage": forward_failure.stage,
                        "reason": forward_failure.reason,
                        "details": forward_failure.details
                    }
                }
            ) from forward_failure


async def resolve_ipv4(host, timeout):
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass

    try:
        loop = asyncio.get_running_loop()

        addresses = await asyncio.wait_for(
            loop.getaddrinfo(
                host,
                None,
                family=socket.AF_INET,
                type=socket.SOCK_STREAM
            ),
            timeout=timeout
        )

        for item in addresses:
            try:
                return str(ipaddress.IPv4Address(item[4][0]))
            except ValueError:
                continue

        raise ProbeFailure(
            "proxy_handshake",
            "No IPv4 address available for SOCKS4"
        )

    except asyncio.CancelledError:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "proxy_handshake",
            "SOCKS4 target DNS timeout",
            exception_details(exc)
        ) from exc

    except ProbeFailure:
        raise

    except Exception as exc:
        raise ProbeFailure(
            "proxy_handshake",
            f"SOCKS4 target DNS failed: {type(exc).__name__}",
            exception_details(exc)
        ) from exc


async def _probe_socks4(
    ip,
    port,
    target,
    timeout,
    settings
):
    reader = None
    writer = None
    last_failure = None
    selected_mode = None
    reply_code = None
    mode_diagnostics = []
    proxy_handshake_details = None

    domain = target["host"].encode("ascii")

    if not 1 <= len(domain) <= 255:
        raise ProbeFailure(
            "proxy_handshake",
            "Invalid SOCKS4a domain length"
        )

    modes = (
        ("socks4a", "socks4")
        if settings["socks4_classic_fallback_enabled"]
        else ("socks4a",)
    )

    for mode in modes:
        current_writer = None

        try:
            current_reader, current_writer = await open_connection(
                ip,
                port,
                timeout,
                max_response_header_bytes=settings[
                    "max_response_header_bytes"
                ]
            )

            if mode == "socks4a":
                destination_ip = b"\x00\x00\x00\x01"

                request = (
                    b"\x04\x01"
                    + target["port"].to_bytes(2, "big")
                    + destination_ip
                    + b"\x00"
                    + domain
                    + b"\x00"
                )

            else:
                destination_ip = await resolve_ipv4(
                    target["host"],
                    timeout
                )

                request = (
                    b"\x04\x01"
                    + target["port"].to_bytes(2, "big")
                    + ipaddress.IPv4Address(
                        destination_ip
                    ).packed
                    + b"\x00"
                )

            current_writer.write(request)

            await asyncio.wait_for(
                current_writer.drain(),
                timeout=timeout
            )

            response = await asyncio.wait_for(
                current_reader.readexactly(8),
                timeout=timeout
            )

            if response[0] != 0:
                raise ProbeFailure(
                    "proxy_handshake",
                    f"Invalid SOCKS4 reply version: {response[0]}",
                    {
                        "mode": mode,
                        "reply_version": response[0],
                        "reply_code": response[1],
                        "reply_hex": response.hex()
                    }
                )

            if response[1] != 90:
                raise ProbeFailure(
                    "proxy_handshake",
                    f"SOCKS4 reply {response[1]} ({mode})",
                    {
                        "mode": mode,
                        "reply_code": response[1],
                        "reply_hex": response.hex(),
                        "reply_codes": {
                            91: "Request rejected or failed",
                            92: "IdentD unavailable",
                            93: "User ID mismatch"
                        }
                    }
                )

            reader = current_reader
            writer = current_writer
            reply_code = response[1]
            selected_mode = mode
            current_writer = None

            proxy_handshake_details = {
                "protocol": "SOCKS4",
                "mode": mode,
                "request_hex": request.hex(),
                "reply_hex": response.hex(),
                "reply_version": response[0],
                "reply_code": response[1],
                "status": "accepted"
            }

            mode_diagnostics.append({
                "mode": mode,
                "status": "accepted",
                "reply_code": response[1],
                "reply_hex": response.hex()
            })

            break

        except asyncio.CancelledError:
            await close_connection(current_writer)
            raise

        except ProbeFailure as exc:
            last_failure = exc
            mode_diagnostics.append({
                "mode": mode,
                "status": "failed",
                "stage": exc.stage,
                "reason": exc.reason,
                "details": exc.details
            })

        except asyncio.TimeoutError as exc:
            last_failure = ProbeFailure(
                "proxy_handshake",
                f"SOCKS4 operation timeout ({mode})",
                exception_details(exc)
            )
            mode_diagnostics.append({
                "mode": mode,
                "status": "failed",
                "reason": last_failure.reason,
                "details": last_failure.details
            })

        except Exception as exc:
            last_failure = ProbeFailure(
                "proxy_handshake",
                f"{type(exc).__name__} ({mode})",
                exception_details(exc)
            )
            mode_diagnostics.append({
                "mode": mode,
                "status": "failed",
                "reason": last_failure.reason,
                "details": last_failure.details
            })

        finally:
            if current_writer is not None:
                await close_connection(current_writer)

    if writer is None:
        if last_failure is not None:
            raise ProbeFailure(
                last_failure.stage,
                last_failure.reason,
                {
                    **last_failure.details,
                    "mode_attempts": mode_diagnostics
                }
            )

        raise ProbeFailure(
            "proxy_handshake",
            "SOCKS4 handshake failed",
            {"mode_attempts": mode_diagnostics}
        )

    try:
        channel = await establish_tls_tunnel(
            reader,
            writer,
            target,
            timeout,
            settings
        )

        response_status = await validate_https_response(
            channel,
            target,
            timeout
        )

        return {
            "ip": ip,
            "port": port,
            "protocol": "socks4",
            "status": "valid",
            "mode": selected_mode,
            "reply_code": reply_code,
            "mode_attempts": mode_diagnostics,
            "proxy_handshake": proxy_handshake_details,
            "target_tls": channel.tls_diagnostics,
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except ProbeFailure as exc:
        details = dict(exc.details)
        details.setdefault("mode_attempts", mode_diagnostics)
        details.setdefault("proxy_handshake", proxy_handshake_details)

        raise ProbeFailure(
            exc.stage,
            exc.reason,
            details
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "target_tls",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            {
                **exception_details(exc),
                "mode_attempts": mode_diagnostics,
                "proxy_handshake": proxy_handshake_details
            }
        ) from exc

    finally:
        await close_connection(writer)


async def read_socks5_reply(reader, timeout):
    details = {}

    try:
        header = await asyncio.wait_for(
            reader.readexactly(4),
            timeout=timeout
        )

        version, reply, reserved, address_type = header

        details = {
            "version": version,
            "reply_code": reply,
            "reserved": reserved,
            "address_type": address_type,
            "header_hex": header.hex()
        }

        if version != 5 or reserved != 0:
            raise ProbeFailure(
                "proxy_handshake",
                "Invalid SOCKS5 reply header",
                details
            )

        if address_type == 1:
            address_bytes = await asyncio.wait_for(
                reader.readexactly(4),
                timeout=timeout
            )
            details["bound_address"] = socket.inet_ntop(
                socket.AF_INET,
                address_bytes
            )

        elif address_type == 3:
            length = await asyncio.wait_for(
                reader.readexactly(1),
                timeout=timeout
            )

            details["domain_length"] = length[0]

            if length[0] == 0:
                raise ProbeFailure(
                    "proxy_handshake",
                    "Invalid SOCKS5 domain address length",
                    details
                )

            address_bytes = await asyncio.wait_for(
                reader.readexactly(length[0]),
                timeout=timeout
            )

            details["bound_address"] = address_bytes.decode(
                "ascii",
                errors="replace"
            )

        elif address_type == 4:
            address_bytes = await asyncio.wait_for(
                reader.readexactly(16),
                timeout=timeout
            )
            details["bound_address"] = socket.inet_ntop(
                socket.AF_INET6,
                address_bytes
            )

        else:
            raise ProbeFailure(
                "proxy_handshake",
                f"Invalid SOCKS5 address type: {address_type}",
                details
            )

        bound_port = await asyncio.wait_for(
            reader.readexactly(2),
            timeout=timeout
        )

        details["bound_port"] = int.from_bytes(
            bound_port,
            "big"
        )

        details["reply_hex"] = (
            header + address_bytes + bound_port
        ).hex()

        return details

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "proxy_handshake",
            "SOCKS5 reply timeout",
            {
                **details,
                **exception_details(exc)
            }
        ) from exc

    except asyncio.IncompleteReadError as exc:
        raise ProbeFailure(
            "proxy_handshake",
            "Incomplete SOCKS5 reply",
            {
                **details,
                **exception_details(exc),
                "partial_bytes": len(exc.partial),
                "partial_hex": exc.partial.hex()
            }
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "proxy_handshake",
            f"{type(exc).__name__}: {str(exc)[:300]}",
            {
                **details,
                **exception_details(exc)
            }
        ) from exc


async def _probe_socks5(
    ip,
    port,
    target,
    timeout,
    settings
):
    writer = None
    stage = "proxy_handshake"
    negotiation = {
        "offered_methods": ["none", "username_password"],
        "selected_method": None,
        "authentication": None,
        "connect_reply": None
    }
    proxy_handshake_details = None

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout,
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ]
        )

        greeting_request = b"\x05\x02\x00\x02"
        writer.write(greeting_request)

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        greeting = await asyncio.wait_for(
            reader.readexactly(2),
            timeout=timeout
        )

        negotiation["greeting"] = {
            "request_hex": greeting_request.hex(),
            "response_hex": greeting.hex(),
            "version": greeting[0],
            "method": greeting[1]
        }

        if greeting[0] != 5:
            raise ProbeFailure(
                "proxy_handshake",
                f"Invalid SOCKS5 greeting version: {greeting[0]}",
                {
                    "greeting_version": greeting[0],
                    "greeting_hex": greeting.hex(),
                    "negotiation": negotiation
                }
            )

        method = greeting[1]
        negotiation["selected_method"] = method

        if method == 255:
            raise ProbeFailure(
                "proxy_handshake",
                "SOCKS5 has no acceptable authentication method",
                {"negotiation": negotiation}
            )

        if method == 2:
            if not settings["socks5_credentials_configured"]:
                raise ProbeFailure(
                    "authentication_required",
                    "SOCKS5 requires username/password authentication",
                    {
                        "negotiation": negotiation,
                        "authentication_method": "username_password"
                    }
                )

            username = settings["socks5_username"].encode("utf-8")
            password = settings["socks5_password"].encode("utf-8")

            auth_request = (
                b"\x01"
                + bytes([len(username)])
                + username
                + bytes([len(password)])
                + password
            )

            writer.write(auth_request)

            await asyncio.wait_for(
                writer.drain(),
                timeout=timeout
            )

            auth_response = await asyncio.wait_for(
                reader.readexactly(2),
                timeout=timeout
            )

            negotiation["authentication"] = {
                "method": "username_password",
                "version": auth_response[0],
                "status": auth_response[1],
                "response_hex": auth_response.hex()
            }

            if auth_response[0] != 1:
                raise ProbeFailure(
                    "proxy_handshake",
                    "Invalid SOCKS5 authentication response version",
                    {"negotiation": negotiation}
                )

            if auth_response[1] != 0:
                raise ProbeFailure(
                    "authentication_failed",
                    "SOCKS5 username/password authentication failed",
                    {"negotiation": negotiation}
                )

            auth_method = "username_password"

        elif method == 0:
            auth_method = "none"
            negotiation["authentication"] = {
                "method": "none",
                "status": "accepted"
            }

        else:
            raise ProbeFailure(
                "proxy_handshake",
                f"Unsupported SOCKS5 authentication method: {method}",
                {"negotiation": negotiation}
            )

        domain = target["host"].encode("ascii")

        if not 1 <= len(domain) <= 255:
            raise ProbeFailure(
                "proxy_handshake",
                "Invalid SOCKS5 domain length"
            )

        request = (
            b"\x05\x01\x00\x03"
            + bytes([len(domain)])
            + domain
            + target["port"].to_bytes(2, "big")
        )

        writer.write(request)

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        reply = await read_socks5_reply(
            reader,
            timeout
        )

        negotiation["connect_reply"] = reply
        negotiation["connect_request_hex"] = request.hex()

        if reply["reply_code"] != 0:
            reply_messages = {
                1: "General SOCKS server failure",
                2: "Connection not allowed by ruleset",
                3: "Network unreachable",
                4: "Host unreachable",
                5: "Connection refused",
                6: "TTL expired",
                7: "Command not supported",
                8: "Address type not supported"
            }

            code = reply["reply_code"]

            raise ProbeFailure(
                "proxy_handshake",
                reply_messages.get(
                    code,
                    f"Unknown SOCKS5 reply: {code}"
                ),
                {"negotiation": negotiation}
            )

        proxy_handshake_details = {
            "protocol": "SOCKS5",
            "greeting": negotiation["greeting"],
            "authentication": negotiation["authentication"],
            "connect_request_hex": request.hex(),
            "connect_reply": reply,
            "status": "accepted"
        }

        stage = "target_tls"

        channel = await establish_tls_tunnel(
            reader,
            writer,
            target,
            timeout,
            settings
        )

        stage = "http_response"

        response_status = await validate_https_response(
            channel,
            target,
            timeout
        )

        return {
            "ip": ip,
            "port": port,
            "protocol": "socks5",
            "status": "valid",
            "auth": auth_method,
            "negotiation": negotiation,
            "proxy_handshake": proxy_handshake_details,
            "target_tls": channel.tls_diagnostics,
            "reply_code": reply["reply_code"],
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except ProbeFailure as exc:
        details = dict(exc.details)
        details.setdefault("negotiation", negotiation)

        if proxy_handshake_details is not None:
            details.setdefault(
                "proxy_handshake",
                proxy_handshake_details
            )

        raise ProbeFailure(
            exc.stage,
            exc.reason,
            details
        ) from exc

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            stage,
            "Operation timeout",
            {
                **exception_details(exc),
                "negotiation": negotiation,
                "proxy_handshake": proxy_handshake_details
            }
        ) from exc

    except asyncio.IncompleteReadError as exc:
        raise ProbeFailure(
            stage,
            "Incomplete SOCKS5 response",
            {
                **exception_details(exc),
                "partial_bytes": len(exc.partial),
                "partial_hex": exc.partial.hex(),
                "negotiation": negotiation,
                "proxy_handshake": proxy_handshake_details
            }
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            stage,
            f"{type(exc).__name__}: {str(exc)[:300]}",
            {
                **exception_details(exc),
                "negotiation": negotiation,
                "proxy_handshake": proxy_handshake_details
            }
        ) from exc

    finally:
        await close_connection(writer)


async def _probe_protocol(
    ip,
    port,
    protocol,
    target,
    timeout,
    settings
):
    if protocol in ("http", "https"):
        return await _probe_http(
            ip,
            port,
            target,
            timeout,
            settings,
            use_tls=(protocol == "https")
        )

    if protocol == "socks4":
        return await _probe_socks4(
            ip,
            port,
            target,
            timeout,
            settings
        )

    if protocol == "socks5":
        return await _probe_socks5(
            ip,
            port,
            target,
            timeout,
            settings
        )

    raise ProbeFailure(
        "protocol_error",
        "Unsupported protocol"
    )


async def probe_http(ip, port, target, timeout, use_tls=False):
    settings = normalize_settings()

    try:
        return await _probe_http(
            ip,
            port,
            target,
            timeout,
            settings,
            use_tls=use_tls
        )
    except ProbeFailure:
        return None


async def probe_socks4(ip, port, target, timeout):
    settings = normalize_settings()

    try:
        return await _probe_socks4(
            ip,
            port,
            target,
            timeout,
            settings
        )
    except ProbeFailure:
        return None


async def probe_socks5(ip, port, target, timeout):
    settings = normalize_settings()

    try:
        return await _probe_socks5(
            ip,
            port,
            target,
            timeout,
            settings
        )
    except ProbeFailure:
        return None


async def probe_protocol(ip, port, protocol, target, timeout):
    settings = normalize_settings()

    try:
        return await _probe_protocol(
            ip,
            port,
            protocol,
            target,
            timeout,
            settings
        )
    except ProbeFailure:
        return None


def is_retryable_failure(failure):
    if not isinstance(failure, ProbeFailure):
        return True

    def inspect(stage, reason, details):
        details = details if isinstance(details, dict) else {}
        reason = str(reason or "").lower()

        if stage in (
            "tcp_connect",
            "proxy_tls_handshake",
            "target_tls",
            "http_response",
            "authentication_required",
            "authentication_failed",
            "unexpected_error"
        ):
            return True

        transient_markers = (
            "timeout",
            "timed out",
            "connection reset",
            "connection refused",
            "connection closed",
            "incomplete",
            "temporarily unavailable",
            "temporary failure",
            "network is unreachable",
            "no route to host",
            "server disconnected",
            "unexpected_error"
        )

        if any(marker in reason for marker in transient_markers):
            return True

        nested_failures = [
            details.get("connect_failure"),
            details.get("forward_failure")
        ]

        nested_failures = [
            item for item in nested_failures
            if isinstance(item, dict)
        ]

        if nested_failures:
            return any(
                inspect(
                    item.get("stage", ""),
                    item.get("reason", ""),
                    item.get("details", {})
                )
                for item in nested_failures
            )

        if stage == "connect_tunnel":
            status = details.get("connect_status")

            if isinstance(status, int):
                if status in (403, 408, 429) or status >= 500:
                    return True

                if status in (400, 404, 405, 501):
                    return False

            attempts = details.get("sni_attempts")

            if isinstance(attempts, list) and attempts:
                return any(
                    inspect(
                        item.get("stage", ""),
                        item.get("reason", ""),
                        item.get("details", {})
                    )
                    for item in attempts
                    if isinstance(item, dict)
                )

            return True

        if stage == "http_forward_response":
            status = details.get("response_status")

            if isinstance(status, int):
                if status in (403, 408, 429) or status >= 500:
                    return True

                if status in (400, 404, 405, 501):
                    return False

            return True

        if stage == "proxy_handshake":
            negotiation = details.get("negotiation")

            if isinstance(negotiation, dict):
                if negotiation.get("selected_method") is not None:
                    return True

                if isinstance(
                    negotiation.get("connect_reply"),
                    dict
                ):
                    return True

            if "greeting_version" in details:
                return details["greeting_version"] == 5

            reply_code = details.get("reply_code")

            if reply_code is not None:
                if reply_code in (91, 92, 93):
                    return True

                return True

            reply_version = details.get("reply_version")

            if reply_version is not None and reply_version != 0:
                return False

            if reply_version == 0:
                return False

            attempts = details.get("mode_attempts")

            if isinstance(attempts, list) and attempts:
                return any(
                    inspect(
                        item.get("stage", ""),
                        item.get("reason", ""),
                        item.get("details", {})
                    )
                    for item in attempts
                    if isinstance(item, dict)
                )

            return True

        if stage == "protocol_error":
            return False

        return True

    return inspect(
        failure.stage,
        failure.reason,
        failure.details
    )


def failure_is_cacheable(failures):
    if not failures:
        return False

    if any(
        not isinstance(failure, ProbeFailure)
        for failure in failures
    ):
        return False

    if any(
        failure.stage in (
            "authentication_required",
            "authentication_failed",
            "unexpected_error"
        )
        for failure in failures
    ):
        return False

    if any(
        is_retryable_failure(failure)
        for failure in failures
    ):
        return False

    return True


async def run_protocol_check(
    tcp_candidates,
    validation_targets,
    timeout=2.5,
    max_concurrent=150,
    logger=None,
    cache=None,
    config=None
):
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError(
            "timeout must be a positive finite number"
        )

    if (
        not isinstance(max_concurrent, int)
        or isinstance(max_concurrent, bool)
        or max_concurrent < 1
    ):
        raise ValueError(
            "max_concurrent must be a positive integer"
        )

    settings = normalize_settings(config)

    protocol_timeout = (
        settings["protocol_timeout_seconds"]
        if settings["protocol_timeout_seconds"] is not None
        else float(timeout)
    )

    started = time.monotonic()
    targets = normalize_targets(validation_targets)
    candidate_sets = normalize_candidate_sets(tcp_candidates)

    endpoints = set()

    for values in candidate_sets.values():
        endpoints.update(values)

    total_jobs = sum(
        len(candidate_sets[protocol])
        for protocol in PROTOCOLS
    )

    queue = asyncio.Queue(
        maxsize=max_concurrent * 4
    )

    results = {
        protocol: []
        for protocol in PROTOCOLS
    }

    authentication_required = []

    failures = {
        protocol: defaultdict(int)
        for protocol in PROTOCOLS
    }

    failure_reasons = {
        protocol: defaultdict(int)
        for protocol in PROTOCOLS
    }

    failure_samples = {
        protocol: []
        for protocol in PROTOCOLS
    }

    completed_jobs = 0
    total_checks = 0
    skipped_cached = 0
    cache_marked_failed = 0
    cache_preserved_retryable = 0

    async def log_progress():
        if not logger:
            return

        counts = {
            name: len(items)
            for name, items in results.items()
        }

        logger.info(
            "Protocol progress | Jobs: %s/%s | Checks: %s | Cached skips: %s | Valid: %s | Authentication required: %s",
            completed_jobs,
            total_jobs,
            total_checks,
            skipped_cached,
            counts,
            len(authentication_required)
        )

    async def producer():
        for protocol in PROTOCOLS:
            for ip, port in sorted(candidate_sets[protocol]):
                await queue.put((ip, port, protocol))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed_jobs
        nonlocal total_checks
        nonlocal skipped_cached
        nonlocal cache_marked_failed
        nonlocal cache_preserved_retryable

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port, protocol = job

                if cache and cache.is_blocked(
                    scope="protocol",
                    ip=ip,
                    port=port,
                    protocol=protocol
                ):
                    skipped_cached += 1
                    completed_jobs += 1
                    continue

                endpoint_valid = False
                endpoint_auth_required = False
                endpoint_failures = []

                for target in targets:
                    total_checks += 1
                    probe_started = time.monotonic()

                    try:
                        result = await _probe_protocol(
                            ip,
                            port,
                            protocol,
                            target,
                            protocol_timeout,
                            settings
                        )

                        probe_duration = round(
                            (time.monotonic() - probe_started) * 1000,
                            2
                        )

                        if isinstance(result, dict):
                            result["timings"] = {
                                "total_ms": probe_duration
                            }

                            results[protocol].append(result)
                            endpoint_valid = True
                            break

                    except asyncio.CancelledError:
                        raise

                    except ProbeFailure as exc:
                        probe_duration = round(
                            (time.monotonic() - probe_started) * 1000,
                            2
                        )

                        failure_details = dict(exc.details)
                        failure_details["timings"] = {
                            "total_ms": probe_duration
                        }

                        timed_failure = ProbeFailure(
                            exc.stage,
                            exc.reason,
                            failure_details
                        )

                        endpoint_failures.append(timed_failure)
                        failures[protocol][exc.stage] += 1
                        failure_reasons[protocol][
                            exc.reason
                        ] += 1

                        if len(failure_samples[protocol]) < MAX_FAILURE_SAMPLES:
                            failure_samples[protocol].append({
                                "ip": ip,
                                "port": port,
                                "protocol": protocol,
                                "target": target,
                                "stage": timed_failure.stage,
                                "reason": timed_failure.reason,
                                "details": timed_failure.details
                            })

                        if exc.stage == "authentication_required":
                            authentication_required.append({
                                "ip": ip,
                                "port": port,
                                "protocol": protocol,
                                "status": "authentication_required",
                                "target": target,
                                "details": failure_details
                            })
                            endpoint_auth_required = True
                            break

                        if exc.stage == "authentication_failed":
                            endpoint_auth_required = True
                            break

                    except Exception as exc:
                        probe_duration = round(
                            (time.monotonic() - probe_started) * 1000,
                            2
                        )

                        error_details = exception_details(exc)
                        error_details["timings"] = {
                            "total_ms": probe_duration
                        }

                        unexpected = ProbeFailure(
                            "unexpected_error",
                            type(exc).__name__,
                            error_details
                        )

                        endpoint_failures.append(unexpected)
                        failures[protocol]["unexpected_error"] += 1
                        failure_reasons[protocol][
                            type(exc).__name__
                        ] += 1

                        if len(failure_samples[protocol]) < MAX_FAILURE_SAMPLES:
                            failure_samples[protocol].append({
                                "ip": ip,
                                "port": port,
                                "protocol": protocol,
                                "target": target,
                                "stage": "unexpected_error",
                                "reason": type(exc).__name__,
                                "details": error_details
                            })

                    if logger and total_checks % 250 == 0:
                        await log_progress()

                if not endpoint_valid and cache:
                    if endpoint_auth_required:
                        cache_preserved_retryable += 1

                    elif failure_is_cacheable(endpoint_failures):
                        cache.mark_failed(
                            scope="protocol",
                            ip=ip,
                            port=port,
                            protocol=protocol,
                            reason="all_validation_targets_failed"
                        )
                        cache_marked_failed += 1

                    elif endpoint_failures:
                        cache_preserved_retryable += 1

                completed_jobs += 1

                if logger and completed_jobs % 100 == 0:
                    await log_progress()

            finally:
                queue.task_done()

    workers = [
        asyncio.create_task(worker())
        for _ in range(max_concurrent)
    ]

    producer_task = asyncio.create_task(producer())

    try:
        await asyncio.gather(
            producer_task,
            *workers
        )

    except BaseException:
        producer_task.cancel()

        for task in workers:
            task.cancel()

        await asyncio.gather(
            producer_task,
            *workers,
            return_exceptions=True
        )

        raise

    elapsed = round(
        time.monotonic() - started,
        3
    )

    failure_summary = {
        protocol: {
            "stages": dict(failures[protocol]),
            "reasons": dict(failure_reasons[protocol])
        }
        for protocol in PROTOCOLS
    }

    output_settings = {
        key: value
        for key, value in settings.items()
        if key not in ("socks5_username", "socks5_password")
    }

    output_settings["protocol_timeout_seconds"] = protocol_timeout

    output = {
        "total_endpoints": len(endpoints),
        "total_targets": len(targets),
        "total_jobs": total_jobs,
        "total_checks": total_checks,
        "actual_checks": total_checks,
        "skipped_cached": skipped_cached,
        "authentication_required_count": len(
            authentication_required
        ),
        "authentication_required": authentication_required,
        "cache_marked_failed": cache_marked_failed,
        "cache_preserved_retryable": cache_preserved_retryable,
        "protocols": {
            name: len(items)
            for name, items in results.items()
        },
        "failures": failure_summary,
        "failure_samples": failure_samples,
        "results": results,
        "validation_targets": targets,
        "settings": output_settings,
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "Protocol check completed | Endpoints: %s | Jobs: %s | Checks: %s | Cached skips: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Auth required: %s | Cache marked failed: %s | Cache preserved: %s | Duration: %ss",
            len(endpoints),
            total_jobs,
            total_checks,
            skipped_cached,
            len(results["http"]),
            len(results["https"]),
            len(results["socks4"]),
            len(results["socks5"]),
            len(authentication_required),
            cache_marked_failed,
            cache_preserved_retryable,
            elapsed
        )

        for protocol in PROTOCOLS:
            logger.info(
                "Protocol failures | %s | Stages: %s",
                protocol.upper(),
                dict(failures[protocol])
            )

    return output


def merge_endpoint_file(path, new_results):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    existing = []
    seen = set()

    if path.exists():
        with open(path, "r", encoding="utf-8") as file:
            for line in file:
                endpoint = parse_endpoint(line.strip())

                if endpoint is None:
                    continue

                normalized = f"{endpoint[0]}:{endpoint[1]}"

                if normalized not in seen:
                    existing.append(normalized)
                    seen.add(normalized)

    for item in new_results:
        if not isinstance(item, dict):
            continue

        endpoint = parse_endpoint(item)

        if endpoint is None:
            continue

        normalized = f"{endpoint[0]}:{endpoint[1]}"

        if normalized not in seen:
            existing.append(normalized)
            seen.add(normalized)

    temp_path = path.with_suffix(path.suffix + ".tmp")

    try:
        with open(temp_path, "w", encoding="utf-8") as file:
            for endpoint in existing:
                file.write(f"{endpoint}\n")
            file.flush()

        temp_path.replace(path)

    finally:
        if temp_path.exists():
            temp_path.unlink()

    return len(existing)


def save_protocol_results(result, output_dir):
    output_dir = Path(output_dir)
    protocols_dir = output_dir / "protocols"

    output_dir.mkdir(parents=True, exist_ok=True)
    protocols_dir.mkdir(parents=True, exist_ok=True)

    files = {
        "http": {
            "latest": "http_candidates.txt",
            "persistent": "http.txt"
        },
        "https": {
            "latest": "https_candidates.txt",
            "persistent": "https.txt"
        },
        "socks4": {
            "latest": "socks4_candidates.txt",
            "persistent": "socks4.txt"
        },
        "socks5": {
            "latest": "socks5_candidates.txt",
            "persistent": "socks5.txt"
        }
    }

    saved_paths = {}
    storage_summary = {}

    for protocol, filenames in files.items():
        protocol_results = (
            result.get("results", {}).get(protocol, [])
        )

        latest_path = protocols_dir / filenames["latest"]
        latest_temp = latest_path.with_suffix(
            latest_path.suffix + ".tmp"
        )

        latest_endpoints = []
        latest_seen = set()

        for item in protocol_results:
            if not isinstance(item, dict):
                continue

            endpoint = parse_endpoint(item)

            if endpoint is None:
                continue

            normalized = f"{endpoint[0]}:{endpoint[1]}"

            if normalized not in latest_seen:
                latest_endpoints.append(normalized)
                latest_seen.add(normalized)

        try:
            with open(latest_temp, "w", encoding="utf-8") as file:
                for endpoint in latest_endpoints:
                    file.write(f"{endpoint}\n")
                file.flush()

            latest_temp.replace(latest_path)

        finally:
            if latest_temp.exists():
                latest_temp.unlink()

        persistent_path = output_dir / filenames["persistent"]

        total_saved = merge_endpoint_file(
            persistent_path,
            protocol_results
        )

        saved_paths[protocol] = {
            "latest": latest_path,
            "persistent": persistent_path
        }

        storage_summary[protocol] = {
            "new_valid": len(latest_endpoints),
            "total_saved": total_saved
        }

    details = dict(result)
    details["summary"] = dict(details.get("summary") or {})
    details["summary"]["persistent_storage"] = storage_summary

    json_path = protocols_dir / "protocol_details.json"
    json_temp = json_path.with_suffix(json_path.suffix + ".tmp")

    try:
        with open(json_temp, "w", encoding="utf-8") as file:
            json.dump(
                details,
                file,
                ensure_ascii=False,
                indent=2,
                allow_nan=False
            )
            file.write("\n")
            file.flush()

        json_temp.replace(json_path)

    finally:
        if json_temp.exists():
            json_temp.unlink()

    saved_paths["details"] = json_path

    return saved_paths
