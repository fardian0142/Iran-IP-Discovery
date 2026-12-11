
import asyncio
import ipaddress
import json
import math
import os
import socket
import ssl
import time
from collections import defaultdict
from pathlib import Path

PROTOCOLS = ("http", "https", "socks4", "socks5")
USER_AGENT = "Arista-IP-Discovery/1.0"
MAX_RESPONSE_HEADER = 16384
READ_CHUNK_SIZE = 16384
MAX_CONCURRENCY = 1000


class ProbeFailure(Exception):
    def __init__(self, stage, reason=""):
        self.stage = stage
        self.reason = reason or stage
        super().__init__(self.reason)


def normalize_settings(config=None):
    config = config if isinstance(config, dict) else {}

    settings = {
        "http_forward_enabled": config.get(
            "proxy_scan_http_forward_enabled", True
        ),
        "socks4_classic_fallback_enabled": config.get(
            "proxy_scan_socks4_classic_fallback_enabled", True
        ),
        "verify_target_tls": config.get(
            "proxy_scan_verify_target_tls", True
        ),
        "max_response_header_bytes": config.get(
            "proxy_scan_max_response_header_bytes",
            MAX_RESPONSE_HEADER
        ),
        "read_chunk_size": config.get(
            "proxy_scan_read_chunk_size",
            READ_CHUNK_SIZE
        )
    }

    for key in (
        "http_forward_enabled",
        "socks4_classic_fallback_enabled",
        "verify_target_tls"
    ):
        if not isinstance(settings[key], bool):
            raise ValueError(f"{key} must be a boolean")

    for key in (
        "max_response_header_bytes",
        "read_chunk_size"
    ):
        value = settings[key]

        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 1024 <= value <= 1048576
        ):
            raise ValueError(
                f"{key} must be an integer between 1024 and 1048576"
            )

    return settings


def normalize_timeout(value):
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError("timeout must be a positive finite number")

    return float(value)


def normalize_concurrency(value):
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 1 <= value <= MAX_CONCURRENCY
    ):
        raise ValueError(
            f"max_concurrent must be an integer between 1 and {MAX_CONCURRENCY}"
        )

    return value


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
    targets = []
    seen = set()

    if not isinstance(validation_targets, (list, tuple)):
        raise ValueError("validation_targets must be a list")

    for item in validation_targets:
        if not isinstance(item, dict):
            continue

        host = item.get("host", "")
        path = item.get("path", "/")
        proxy_sni = item.get("proxy_sni", "")

        if not all(
            isinstance(value, str)
            for value in (host, path, proxy_sni)
        ):
            continue

        host = host.strip()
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
        except ValueError:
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

        try:
            host = host.encode("idna").decode("ascii")

            if proxy_sni:
                proxy_sni = proxy_sni.encode("idna").decode("ascii")

        except UnicodeError:
            continue

        key = (
            host.lower(),
            port,
            http_port,
            path,
            proxy_sni.lower()
        )

        if key in seen:
            continue

        seen.add(key)

        targets.append({
            "host": host,
            "port": port,
            "http_port": http_port,
            "path": path,
            "proxy_sni": proxy_sni or None
        })

    if not targets:
        raise ValueError("No valid validation targets configured")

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


def normalize_protocol_ports(config=None):
    config = config if isinstance(config, dict) else {}
    configured = config.get("proxy_scan_protocol_ports", {})

    defaults = {
        "http": [
            80, 8080, 3128, 8000, 8888, 8081, 8118, 9090,
            8001, 8082, 8083, 8088, 8090, 8091, 8123,
            8880, 8889, 9000, 9999, 10000
        ],
        "https": [443, 8443, 9443, 4443, 2053, 2083, 2087, 2096, 8448],
        "socks4": [1080, 1081, 4145, 9050, 1085, 1086, 1090],
        "socks5": [1080, 1081, 1088, 9050, 9150, 1085, 1086, 1090, 10800]
    }

    output = {}

    for protocol in PROTOCOLS:
        values = configured.get(protocol) if isinstance(configured, dict) else None

        if values is None:
            values = defaults[protocol]

        if isinstance(values, int) and not isinstance(values, bool):
            values = [values]

        if not isinstance(values, (list, tuple, set)):
            raise ValueError(
                f"Invalid port configuration for {protocol}"
            )

        ports = set()

        for value in values:
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 65535
            ):
                raise ValueError(
                    f"Invalid port in {protocol} configuration"
                )

            ports.add(value)

        output[protocol] = ports

    return output


def normalize_candidate_sets(tcp_candidates, config=None):
    candidate_sets = {
        protocol: set()
        for protocol in PROTOCOLS
    }

    if isinstance(tcp_candidates, dict):
        protocol_candidates = tcp_candidates.get("protocol_candidates")

        if isinstance(protocol_candidates, dict):
            for protocol in PROTOCOLS:
                values = protocol_candidates.get(protocol)

                if values is None:
                    values = protocol_candidates.get(protocol.upper())

                if values is None:
                    continue

                if isinstance(values, (str, bytes, dict)):
                    values = [values]

                for endpoint in values:
                    parsed = parse_endpoint(endpoint)

                    if parsed is not None:
                        candidate_sets[protocol].add(parsed)

            if any(candidate_sets.values()):
                return candidate_sets

        has_protocol_keys = any(
            protocol in tcp_candidates or protocol.upper() in tcp_candidates
            for protocol in PROTOCOLS
        )

        if has_protocol_keys:
            for protocol in PROTOCOLS:
                values = tcp_candidates.get(protocol)

                if values is None:
                    values = tcp_candidates.get(protocol.upper())

                if values is None:
                    continue

                if isinstance(values, (str, bytes, dict)):
                    values = [values]

                for endpoint in values:
                    parsed = parse_endpoint(endpoint)

                    if parsed is not None:
                        candidate_sets[protocol].add(parsed)

            if any(candidate_sets.values()):
                return candidate_sets

        all_candidates = tcp_candidates.get("candidates")

        if all_candidates is None:
            all_candidates = tcp_candidates.get("endpoints")

    else:
        all_candidates = tcp_candidates

    if isinstance(all_candidates, (str, bytes, dict)):
        all_candidates = [all_candidates]

    if all_candidates is None:
        all_candidates = []

    port_groups = normalize_protocol_ports(config)

    for endpoint in all_candidates:
        parsed = parse_endpoint(endpoint)

        if parsed is None:
            continue

        _, port = parsed

        for protocol in PROTOCOLS:
            if port in port_groups[protocol]:
                candidate_sets[protocol].add(parsed)

    return candidate_sets


async def open_connection(
    ip,
    port,
    timeout,
    use_tls=False,
    server_hostname=None,
    max_response_header_bytes=MAX_RESPONSE_HEADER
):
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
            "TCP connection timeout"
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "tcp_connect",
            type(exc).__name__
        ) from exc

    if not use_tls:
        return reader, writer

    try:
        context = build_tls_context(verify=False)

        await asyncio.wait_for(
            writer.start_tls(
                context,
                server_hostname=server_hostname,
                ssl_handshake_timeout=timeout
            ),
            timeout=timeout + 0.5
        )

        return reader, writer

    except asyncio.CancelledError:
        await close_connection(writer)
        raise

    except asyncio.TimeoutError as exc:
        await close_connection(writer)

        raise ProbeFailure(
            "proxy_tls_handshake",
            "HTTPS proxy TLS handshake timeout"
        ) from exc

    except Exception as exc:
        await close_connection(writer)

        raise ProbeFailure(
            "proxy_tls_handshake",
            type(exc).__name__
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

        status_code = int(parts[1])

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


async def read_http_response(
    reader,
    timeout,
    failure_stage="http_response",
    max_response_header_bytes=MAX_RESPONSE_HEADER
):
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
            "HTTP header read timeout"
        ) from exc

    except asyncio.LimitOverrunError as exc:
        raise ProbeFailure(
            failure_stage,
            "HTTP response header exceeds limit"
        ) from exc

    except asyncio.IncompleteReadError as exc:
        raise ProbeFailure(
            failure_stage,
            "Incomplete HTTP response"
        ) from exc

    if len(response) > max_response_header_bytes:
        raise ProbeFailure(
            failure_stage,
            "HTTP response header exceeds limit"
        )

    try:
        return parse_http_status(response)

    except ProbeFailure as exc:
        raise ProbeFailure(
            failure_stage,
            exc.reason
        ) from exc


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

    try:
        await asyncio.wait_for(
            channel.handshake(),
            timeout=timeout + 0.5
        )

    except asyncio.CancelledError:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "target_tls",
            "Target TLS handshake timeout"
        ) from exc

    except ProbeFailure:
        raise

    except Exception as exc:
        raise ProbeFailure(
            "target_tls",
            type(exc).__name__
        ) from exc

    return channel


async def validate_https_response(channel, target, timeout):
    request = (
        f"GET {target['path']} HTTP/1.1\r\n"
        f"Host: {target['host']}\r\n"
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
            "Target HTTP response timeout"
        ) from exc

    except ProbeFailure:
        raise

    except Exception as exc:
        raise ProbeFailure(
            "http_response",
            type(exc).__name__
        ) from exc

    status_code = parse_http_status(response)

    if not 200 <= status_code < 400:
        raise ProbeFailure(
            "http_response",
            f"HTTP status {status_code}"
        )

    return status_code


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

        status_code = await read_http_response(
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
            "HTTP proxy request timeout"
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "http_response",
            type(exc).__name__
        ) from exc

    if not 200 <= status_code < 400:
        raise ProbeFailure(
            "http_response",
            f"HTTP status {status_code}"
        )

    return status_code


async def _probe_http_connect(
    ip,
    port,
    target,
    timeout,
    settings,
    use_tls=False
):
    writer = None
    stage = "proxy_handshake"

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout,
            use_tls=use_tls,
            server_hostname=target.get("proxy_sni"),
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ]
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

        connect_status = await read_http_response(
            reader,
            timeout,
            failure_stage="connect_tunnel",
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ]
        )

        if not 200 <= connect_status < 300:
            raise ProbeFailure(
                "connect_tunnel",
                f"CONNECT status {connect_status}"
            )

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
            "protocol": "https" if use_tls else "http",
            "status": "valid",
            "method": "CONNECT",
            "connect_status": connect_status,
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            stage,
            "Operation timeout"
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            stage,
            type(exc).__name__
        ) from exc

    finally:
        await close_connection(writer)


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
            "HTTP proxy request timeout"
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "http_response",
            type(exc).__name__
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
            raise ProbeFailure(
                forward_failure.stage,
                (
                    f"CONNECT failed: {connect_failure.reason}; "
                    f"HTTP GET failed: {forward_failure.reason}"
                )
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
            address = item[4][0]

            try:
                return str(ipaddress.IPv4Address(address))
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
            "SOCKS4 target DNS timeout"
        ) from exc

    except ProbeFailure:
        raise

    except Exception as exc:
        raise ProbeFailure(
            "proxy_handshake",
            f"SOCKS4 target DNS failed: {type(exc).__name__}"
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
                    "Invalid SOCKS4 reply version"
                )

            if response[1] != 90:
                raise ProbeFailure(
                    "proxy_handshake",
                    f"SOCKS4 reply {response[1]} ({mode})"
                )

            reader = current_reader
            writer = current_writer
            reply_code = response[1]
            selected_mode = mode
            current_writer = None
            break

        except asyncio.CancelledError:
            await close_connection(current_writer)
            raise

        except ProbeFailure as exc:
            last_failure = exc

        except asyncio.TimeoutError:
            last_failure = ProbeFailure(
                "proxy_handshake",
                f"SOCKS4 operation timeout ({mode})"
            )

        except Exception as exc:
            last_failure = ProbeFailure(
                "proxy_handshake",
                f"{type(exc).__name__} ({mode})"
            )

        finally:
            if current_writer is not None:
                await close_connection(current_writer)

    if writer is None:
        if last_failure is not None:
            raise last_failure

        raise ProbeFailure(
            "proxy_handshake",
            "SOCKS4 handshake failed"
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
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except Exception as exc:
        raise ProbeFailure(
            "target_tls",
            type(exc).__name__
        ) from exc

    finally:
        await close_connection(writer)


async def read_socks5_reply(reader, timeout):
    try:
        header = await asyncio.wait_for(
            reader.readexactly(4),
            timeout=timeout
        )

        version, reply, reserved, address_type = header

        if version != 5 or reserved != 0:
            raise ProbeFailure(
                "proxy_handshake",
                "Invalid SOCKS5 reply header"
            )

        if address_type == 1:
            await asyncio.wait_for(
                reader.readexactly(4),
                timeout=timeout
            )

        elif address_type == 3:
            length = await asyncio.wait_for(
                reader.readexactly(1),
                timeout=timeout
            )

            await asyncio.wait_for(
                reader.readexactly(length[0]),
                timeout=timeout
            )

        elif address_type == 4:
            await asyncio.wait_for(
                reader.readexactly(16),
                timeout=timeout
            )

        else:
            raise ProbeFailure(
                "proxy_handshake",
                "Invalid SOCKS5 address type"
            )

        await asyncio.wait_for(
            reader.readexactly(2),
            timeout=timeout
        )

        return reply

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            "proxy_handshake",
            "SOCKS5 reply timeout"
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            "proxy_handshake",
            type(exc).__name__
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

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout,
            max_response_header_bytes=settings[
                "max_response_header_bytes"
            ]
        )

        writer.write(b"\x05\x01\x00")

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        greeting = await asyncio.wait_for(
            reader.readexactly(2),
            timeout=timeout
        )

        if greeting[0] != 5:
            raise ProbeFailure(
                "proxy_handshake",
                "Invalid SOCKS5 greeting version"
            )

        method = greeting[1]

        if method == 2:
            raise ProbeFailure(
                "authentication_required",
                "SOCKS5 requires username/password authentication"
            )

        if method == 255:
            raise ProbeFailure(
                "proxy_handshake",
                "SOCKS5 has no acceptable authentication method"
            )

        if method != 0:
            raise ProbeFailure(
                "proxy_handshake",
                f"Unsupported SOCKS5 authentication method: {method}"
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

        if reply != 0:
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

            raise ProbeFailure(
                "proxy_handshake",
                reply_messages.get(
                    reply,
                    f"Unknown SOCKS5 reply: {reply}"
                )
            )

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
            "auth": "none",
            "reply_code": reply,
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except ProbeFailure:
        raise

    except asyncio.TimeoutError as exc:
        raise ProbeFailure(
            stage,
            "Operation timeout"
        ) from exc

    except Exception as exc:
        raise ProbeFailure(
            stage,
            type(exc).__name__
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
            normalize_timeout(timeout),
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
            normalize_timeout(timeout),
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
            normalize_timeout(timeout),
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
            normalize_timeout(timeout),
            settings
        )

    except ProbeFailure:
        return None


async def run_protocol_check(
    tcp_candidates,
    validation_targets,
    timeout=2.5,
    max_concurrent=150,
    logger=None,
    cache=None,
    config=None
):
    timeout = normalize_timeout(timeout)
    max_concurrent = normalize_concurrency(max_concurrent)

    settings = normalize_settings(config)
    started = time.monotonic()
    candidate_sets = normalize_candidate_sets(
        tcp_candidates,
        config=config
    )

    endpoints = set()

    for values in candidate_sets.values():
        endpoints.update(values)

    targets = normalize_targets(validation_targets)

    total_jobs = sum(
        len(candidate_sets[protocol])
        for protocol in PROTOCOLS
    )

    results = {
        protocol: []
        for protocol in PROTOCOLS
    }

    failures = {
        protocol: defaultdict(int)
        for protocol in PROTOCOLS
    }

    failure_reasons = {
        protocol: defaultdict(int)
        for protocol in PROTOCOLS
    }

    completed_jobs = 0
    total_checks = 0
    skipped_cached = 0

    if total_jobs == 0:
        elapsed = round(time.monotonic() - started, 3)

        output = {
            "total_endpoints": 0,
            "total_targets": len(targets),
            "total_jobs": 0,
            "total_checks": 0,
            "actual_checks": 0,
            "skipped_cached": 0,
            "protocols": {
                protocol: 0
                for protocol in PROTOCOLS
            },
            "failures": {
                protocol: {
                    "stages": {},
                    "reasons": {}
                }
                for protocol in PROTOCOLS
            },
            "results": results,
            "validation_targets": targets,
            "settings": settings,
            "elapsed_seconds": elapsed
        }

        if logger:
            logger.info(
                "Protocol check skipped | No TCP candidates matched configured protocol ports"
            )

        return output

    queue = asyncio.Queue(
        maxsize=max_concurrent * 4
    )

    async def log_progress():
        if not logger:
            return

        counts = {
            name: len(items)
            for name, items in results.items()
        }

        logger.info(
            "Protocol progress | Jobs: %s/%s | Checks: %s | Cached skips: %s | Valid: %s",
            completed_jobs,
            total_jobs,
            total_checks,
            skipped_cached,
            counts
        )

    async def producer():
        for protocol in PROTOCOLS:
            for ip, port in sorted(
                candidate_sets[protocol],
                key=lambda item: (
                    int(ipaddress.IPv4Address(item[0])),
                    item[1]
                )
            ):
                await queue.put(
                    (ip, port, protocol)
                )

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed_jobs
        nonlocal total_checks
        nonlocal skipped_cached

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port, protocol = job

                if cache is not None:
                    try:
                        blocked = cache.is_blocked(
                            scope="protocol",
                            ip=ip,
                            port=port,
                            protocol=protocol
                        )
                    except Exception as exc:
                        blocked = False

                        if logger:
                            logger.warning(
                                "Protocol cache lookup failed | %s:%s | %s",
                                ip,
                                port,
                                type(exc).__name__
                            )

                    if blocked:
                        skipped_cached += 1
                        completed_jobs += 1
                        continue

                endpoint_valid = False

                for target in targets:
                    total_checks += 1

                    try:
                        result = await _probe_protocol(
                            ip,
                            port,
                            protocol,
                            target,
                            timeout,
                            settings
                        )

                        if result is not None:
                            results[protocol].append(result)
                            endpoint_valid = True
                            break

                    except asyncio.CancelledError:
                        raise

                    except ProbeFailure as exc:
                        failures[protocol][exc.stage] += 1
                        failure_reasons[protocol][
                            exc.reason
                        ] += 1

                        if (
                            protocol == "socks5"
                            and exc.stage == "authentication_required"
                        ):
                            break

                    except Exception as exc:
                        failures[protocol][
                            "unexpected_error"
                        ] += 1

                        failure_reasons[protocol][
                            type(exc).__name__
                        ] += 1

                    if logger and total_checks % 250 == 0:
                        await log_progress()

                if not endpoint_valid and cache is not None:
                    try:
                        cache.mark_failed(
                            scope="protocol",
                            ip=ip,
                            port=port,
                            protocol=protocol,
                            reason="all_validation_targets_failed"
                        )
                    except Exception as exc:
                        if logger:
                            logger.warning(
                                "Protocol cache update failed | %s:%s | %s",
                                ip,
                                port,
                                type(exc).__name__
                            )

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

    output = {
        "total_endpoints": len(endpoints),
        "total_targets": len(targets),
        "total_jobs": total_jobs,
        "total_checks": total_checks,
        "actual_checks": total_checks,
        "skipped_cached": skipped_cached,
        "protocols": {
            name: len(items)
            for name, items in results.items()
        },
        "failures": failure_summary,
        "results": results,
        "validation_targets": targets,
        "settings": settings,
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "Protocol check completed | Endpoints: %s | Jobs: %s | Checks: %s | Cached skips: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Duration: %ss",
            len(endpoints),
            total_jobs,
            total_checks,
            skipped_cached,
            len(results["http"]),
            len(results["https"]),
            len(results["socks4"]),
            len(results["socks5"]),
            elapsed
        )

        for protocol in PROTOCOLS:
            logger.info(
                "Protocol failures | %s | Stages: %s",
                protocol.upper(),
                dict(failures[protocol])
            )

    return output


def atomic_write_text(path, lines):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temp_path = path.with_suffix(
        path.suffix + ".tmp"
    )

    try:
        with open(
            temp_path,
            "w",
            encoding="utf-8"
        ) as file:
            for line in lines:
                file.write(f"{line}\n")

            file.flush()
            os.fsync(file.fileno())

        temp_path.replace(path)

    finally:
        if temp_path.exists():
            temp_path.unlink()


def atomic_write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temp_path = path.with_suffix(
        path.suffix + ".tmp"
    )

    try:
        with open(
            temp_path,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(
                data,
                file,
                ensure_ascii=False,
                indent=2,
                allow_nan=False
            )

            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        temp_path.replace(path)

    finally:
        if temp_path.exists():
            temp_path.unlink()


def merge_endpoint_file(path, new_results):
    path = Path(path)
    existing = []
    seen = set()

    if path.exists():
        with open(
            path,
            "r",
            encoding="utf-8"
        ) as file:
            for line in file:
                endpoint = parse_endpoint(
                    line.strip()
                )

                if endpoint is None:
                    continue

                normalized = (
                    f"{endpoint[0]}:{endpoint[1]}"
                )

                if normalized not in seen:
                    existing.append(normalized)
                    seen.add(normalized)

    for item in new_results:
        if not isinstance(item, dict):
            continue

        endpoint = parse_endpoint(item)

        if endpoint is None:
            continue

        normalized = (
            f"{endpoint[0]}:{endpoint[1]}"
        )

        if normalized not in seen:
            existing.append(normalized)
            seen.add(normalized)

    atomic_write_text(path, existing)

    return len(existing)


def save_protocol_results(result, output_dir):
    output_dir = Path(output_dir)
    protocols_dir = output_dir / "protocols"

    output_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    protocols_dir.mkdir(
        parents=True,
        exist_ok=True
    )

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

    result_data = result if isinstance(result, dict) else {}
    result_groups = result_data.get("results", {})

    if not isinstance(result_groups, dict):
        result_groups = {}

    for protocol, filenames in files.items():
        protocol_results = result_groups.get(protocol, [])

        if not isinstance(protocol_results, (list, tuple)):
            protocol_results = []

        latest_path = (
            protocols_dir / filenames["latest"]
        )

        latest_endpoints = []
        latest_seen = set()

        for item in protocol_results:
            if not isinstance(item, dict):
                continue

            endpoint = parse_endpoint(item)

            if endpoint is None:
                continue

            normalized = (
                f"{endpoint[0]}:{endpoint[1]}"
            )

            if normalized not in latest_seen:
                latest_endpoints.append(normalized)
                latest_seen.add(normalized)

        atomic_write_text(
            latest_path,
            latest_endpoints
        )

        persistent_path = (
            output_dir / filenames["persistent"]
        )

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

    details = dict(result_data)
    details["summary"] = dict(
        details.get("summary") or {}
    )

    details["summary"]["persistent_storage"] = (
        storage_summary
    )

    json_path = (
        protocols_dir / "protocol_details.json"
    )

    atomic_write_json(
        json_path,
        details
    )

    saved_paths["details"] = json_path

    return saved_paths
