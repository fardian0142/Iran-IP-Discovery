import asyncio
import contextvars
import ipaddress
import json
import os
import random
import socket
import ssl
import time
from collections import deque
from pathlib import Path


PROTOCOL_PORTS = {
    "http": [
        80, 8080, 3128, 8000, 8888, 8081, 8118, 9090,
        8001, 8082, 8083, 8088, 8090, 8091, 8123,
        8880, 8889, 9000, 9999, 10000
    ],
    "https": [
        443, 8443, 9443, 4443, 2053, 2083, 2087, 2096, 8448
    ],
    "socks4": [
        1080, 1081, 4145, 9050, 1085, 1086, 1090
    ],
    "socks5": [
        1080, 1081, 1088, 9050, 9150, 1085, 1086, 1090, 10800
    ],
}

DEFAULT_VALIDATION_TARGETS = [
    {
        "host": "www.cloudflare.com",
        "port": 443,
        "path": "/cdn-cgi/trace"
    },
    {
        "host": "www.google.com",
        "port": 443,
        "path": "/generate_204"
    }
]

MAX_WORKERS = 2000
MAX_HTTP_HEADER_BYTES = 16384
MAX_STATUS_LINE_BYTES = 4096
IO_CLOSE_TIMEOUT = 0.5

DIAG_CONTEXT = contextvars.ContextVar("diag_context", default="unknown")
DIAG_STAGE = contextvars.ContextVar("diag_stage", default="idle")
DIAG_LOGGER = contextvars.ContextVar("diag_logger", default=None)


def normalize_validation_targets(targets):
    if not isinstance(targets, list) or not targets:
        raise ValueError("validation_targets must be a non-empty list")

    normalized = []
    seen = set()

    for item in targets:
        if not isinstance(item, dict):
            raise ValueError("Each validation target must be an object")

        host = str(item.get("host", "")).strip()
        port = item.get("port", 443)
        path = str(item.get("path", "/")).strip()

        if not host or any(char in host for char in "/:@?#"):
            raise ValueError(f"Invalid validation target host: {host}")

        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ValueError(f"Invalid validation target port: {port}")

        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"Invalid validation target host: {host}") from exc

        if not path.startswith("/"):
            path = "/" + path

        if any(char in path for char in "\r\n"):
            raise ValueError("Invalid validation target path")

        try:
            path.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "Validation target path must use ASCII characters"
            ) from exc

        key = (host.lower(), port, path)

        if key in seen:
            continue

        seen.add(key)
        normalized.append({
            "host": host,
            "port": port,
            "path": path
        })

    if not normalized:
        raise ValueError("No valid validation targets configured")

    return normalized


def sample_ips(normalized_cidrs_file, max_ips=10000):
    if max_ips < 1:
        raise ValueError("max_ips must be greater than zero")

    networks = []

    with open(normalized_cidrs_file, "r", encoding="utf-8") as file:
        for line in file:
            value = line.strip()

            if not value:
                continue

            try:
                network = ipaddress.ip_network(value, strict=True)
            except ValueError:
                continue

            if network.version != 4:
                continue

            usable = (
                network.num_addresses
                if network.prefixlen >= 31
                else network.num_addresses - 2
            )

            if usable > 0:
                networks.append((network, usable))

    if not networks:
        return []

    rng = random.SystemRandom()
    rng.shuffle(networks)

    total_available = sum(capacity for _, capacity in networks)
    target = min(max_ips, total_available)
    quotas = [0] * len(networks)
    remaining = target

    while remaining > 0:
        active = [
            index
            for index, (_, capacity) in enumerate(networks)
            if quotas[index] < capacity
        ]

        if not active:
            break

        rng.shuffle(active)
        share = max(1, (remaining + len(active) - 1) // len(active))
        allocated = 0

        for index in active:
            capacity = networks[index][1] - quotas[index]
            amount = min(share, capacity, remaining - allocated)

            if amount <= 0:
                continue

            quotas[index] += amount
            allocated += amount

            if allocated >= remaining:
                break

        if allocated == 0:
            break

        remaining -= allocated

    selected = []

    for (network, usable), quota in zip(networks, quotas):
        if quota <= 0:
            continue

        offsets = rng.sample(range(usable), quota)

        if network.prefixlen >= 31:
            addresses = (
                network.network_address + offset
                for offset in offsets
            )
        else:
            addresses = (
                network.network_address + offset + 1
                for offset in offsets
            )

        selected.extend(str(address) for address in addresses)

    rng.shuffle(selected)
    return selected[:target]


async def _await_io(awaitable, timeout):
    return await asyncio.wait_for(awaitable, timeout=timeout)


def _get_writer_transport(writer):
    if writer is None:
        return None

    try:
        transport = writer.transport
    except Exception:
        transport = None

    if transport is None:
        transport = getattr(writer, "_transport", None)

    return transport


def _abort_writer(writer, fallback_transport=None):
    transport = _get_writer_transport(writer)

    if transport is None:
        transport = fallback_transport

    if transport is None:
        return

    try:
        if not transport.is_closing():
            transport.abort()
    except Exception:
        try:
            transport.abort()
        except Exception:
            pass


async def _close_writer(writer):
    if writer is None:
        return

    transport = _get_writer_transport(writer)

    if transport is None:
        return

    try:
        if transport.is_closing():
            return

        ssl_object = transport.get_extra_info("ssl_object")

        if ssl_object is not None:
            transport.abort()
            return

        writer.close()

        await asyncio.wait_for(
            writer.wait_closed(),
            timeout=IO_CLOSE_TIMEOUT
        )

    except asyncio.CancelledError:
        _abort_writer(writer, transport)
        raise

    except Exception as exc:
        logger = DIAG_LOGGER.get()

        if logger:
            logger.debug(
                "Writer close fallback | Endpoint: %s | Error: %s",
                DIAG_CONTEXT.get(),
                exc
            )

        _abort_writer(writer, transport)


async def check_tcp(ip, port, timeout):
    writer = None

    try:
        _, writer = await _await_io(
            asyncio.open_connection(
                ip,
                port,
                limit=MAX_HTTP_HEADER_BYTES
            ),
            timeout
        )
        return True

    except asyncio.CancelledError:
        raise

    except Exception:
        return False

    finally:
        if writer is not None:
            await _close_writer(writer)


async def _open_proxy(
    ip,
    port,
    timeout,
    use_tls=False,
    tls_server_hostname=None
):
    if use_tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        server_hostname = (
            tls_server_hostname
            if tls_server_hostname is not None
            else ""
        )

        return await asyncio.open_connection(
            ip,
            port,
            ssl=context,
            server_hostname=server_hostname,
            ssl_handshake_timeout=timeout,
            limit=MAX_HTTP_HEADER_BYTES
        )

    return await _await_io(
        asyncio.open_connection(
            ip,
            port,
            limit=MAX_HTTP_HEADER_BYTES
        ),
        timeout
    )


async def _read_status_and_headers(reader, timeout):
    deadline = time.monotonic() + timeout

    try:
        remaining = deadline - time.monotonic()

        if remaining <= 0:
            return None

        status_line = await _await_io(
            reader.readline(),
            remaining
        )

        if (
            not status_line
            or len(status_line) > MAX_STATUS_LINE_BYTES
        ):
            return None

        parts = status_line.decode(
            "latin-1",
            errors="replace"
        ).strip().split()

        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            return None

        try:
            status = int(parts[1])
        except ValueError:
            return None

        if not 100 <= status <= 599:
            return None

        total_size = len(status_line)

        while True:
            remaining = deadline - time.monotonic()

            if remaining <= 0:
                return None

            line = await _await_io(
                reader.readline(),
                remaining
            )

            if not line:
                return None

            total_size += len(line)

            if total_size > MAX_HTTP_HEADER_BYTES:
                return None

            if line in (b"\r\n", b"\n"):
                return status

    except asyncio.CancelledError:
        raise

    except (
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
        OSError,
        ValueError
    ):
        return None


async def _establish_tls_tunnel(reader, writer, target, timeout):
    logger = DIAG_LOGGER.get()
    endpoint = DIAG_CONTEXT.get()
    original_transport = _get_writer_transport(writer)
    stage_token = DIAG_STAGE.set("tls_handshake")

    try:
        context_ssl = ssl.create_default_context()

        await writer.start_tls(
            context_ssl,
            server_hostname=target["host"],
            ssl_handshake_timeout=timeout
        )

        DIAG_STAGE.set("tls_request")

        request = (
            f"GET {target['path']} HTTP/1.1\r\n"
            f"Host: {target['host']}\r\n"
            "Connection: close\r\n"
            "User-Agent: Arista-Discovery/2.1\r\n"
            "Accept: */*\r\n"
            "\r\n"
        )

        writer.write(request.encode("ascii"))
        await _await_io(writer.drain(), timeout)

        DIAG_STAGE.set("http_response")

        status = await _read_status_and_headers(reader, timeout)

        if status is None:
            return "rejected"

        return "valid" if 200 <= status < 400 else "rejected"

    except asyncio.CancelledError:
        _abort_writer(writer, original_transport)

        if logger:
            logger.warning(
                "TLS validation cancelled | Endpoint: %s | Stage: %s",
                endpoint,
                DIAG_STAGE.get()
            )

        raise

    except (
        ssl.SSLError,
        asyncio.TimeoutError,
        OSError,
        ConnectionError,
        RuntimeError,
        ValueError
    ) as exc:
        _abort_writer(writer, original_transport)

        if logger:
            logger.debug(
                "TLS validation failed | Endpoint: %s | "
                "Stage: %s | Error: %s",
                endpoint,
                DIAG_STAGE.get(),
                exc
            )

        return "tls_failed"

    except Exception as exc:
        _abort_writer(writer, original_transport)

        if logger:
            logger.warning(
                "TLS validation exception | Endpoint: %s | "
                "Stage: %s | Error: %s",
                endpoint,
                DIAG_STAGE.get(),
                exc
            )

        return "error"

    finally:
        DIAG_STAGE.reset(stage_token)


async def _probe_http(
    ip,
    port,
    target,
    timeout,
    use_tls=False,
    tls_server_hostname=None
):
    writer = None

    try:
        reader, writer = await _open_proxy(
            ip,
            port,
            timeout,
            use_tls=use_tls,
            tls_server_hostname=tls_server_hostname
        )

        destination = f"{target['host']}:{target['port']}"

        request = (
            f"CONNECT {destination} HTTP/1.1\r\n"
            f"Host: {destination}\r\n"
            "Proxy-Connection: Keep-Alive\r\n"
            "User-Agent: Arista-Discovery/2.1\r\n"
            "\r\n"
        )

        writer.write(request.encode("ascii"))
        await _await_io(writer.drain(), timeout)

        status = await _read_status_and_headers(reader, timeout)

        if status is None:
            return "rejected"

        if status == 407:
            return "auth_required"

        if status != 200:
            return "rejected"

        return await _establish_tls_tunnel(
            reader,
            writer,
            target,
            timeout
        )

    finally:
        await _close_writer(writer)


async def _probe_https(ip, port, target, timeout):
    try:
        return await _probe_http(
            ip,
            port,
            target,
            timeout,
            use_tls=True,
            tls_server_hostname=""
        )

    except asyncio.CancelledError:
        raise

    except asyncio.TimeoutError:
        return "timeout"

    except ssl.SSLError:
        return "tls_failed"

    except (
        OSError,
        ConnectionError,
        asyncio.IncompleteReadError,
        ValueError
    ):
        return "rejected"

    except Exception:
        return "error"


async def _probe_http_forward(ip, port, target, timeout):
    writer = None

    try:
        reader, writer = await _open_proxy(
            ip,
            port,
            timeout
        )

        destination = f"http://{target['host']}{target['path']}"

        request = (
            f"GET {destination} HTTP/1.1\r\n"
            f"Host: {target['host']}\r\n"
            "Connection: close\r\n"
            "User-Agent: Arista-Discovery/2.1\r\n"
            "Accept: */*\r\n"
            "\r\n"
        )

        writer.write(request.encode("ascii"))
        await _await_io(writer.drain(), timeout)

        status = await _read_status_and_headers(reader, timeout)

        if status is None:
            return "rejected"

        return "valid" if 200 <= status < 400 else "rejected"

    finally:
        await _close_writer(writer)


async def _consume_socks5_address(reader, address_type, timeout):
    if address_type == 1:
        await _await_io(reader.readexactly(4), timeout)

    elif address_type == 3:
        length = (await _await_io(reader.readexactly(1), timeout))[0]

        if length == 0:
            raise ValueError("Empty SOCKS5 domain address")

        await _await_io(reader.readexactly(length), timeout)

    elif address_type == 4:
        await _await_io(reader.readexactly(16), timeout)

    else:
        raise ValueError("Unsupported SOCKS5 address type")

    await _await_io(reader.readexactly(2), timeout)


async def _probe_socks5(ip, port, target, timeout):
    writer = None

    try:
        reader, writer = await _open_proxy(ip, port, timeout)

        writer.write(b"\x05\x02\x00\x02")
        await _await_io(writer.drain(), timeout)

        greeting = await _await_io(
            reader.readexactly(2),
            timeout
        )

        if greeting[0] != 5:
            return "rejected"

        if greeting[1] == 2:
            return "auth_required"

        if greeting[1] != 0:
            return "rejected"

        domain = target["host"].encode("idna")

        if not 1 <= len(domain) <= 255:
            return "rejected"

        request = (
            b"\x05\x01\x00\x03"
            + bytes([len(domain)])
            + domain
            + target["port"].to_bytes(2, "big")
        )

        writer.write(request)
        await _await_io(writer.drain(), timeout)

        response = await _await_io(
            reader.readexactly(4),
            timeout
        )

        if response[0] != 5 or response[1] != 0 or response[2] != 0:
            return "rejected"

        await _consume_socks5_address(
            reader,
            response[3],
            timeout
        )

        return await _establish_tls_tunnel(
            reader,
            writer,
            target,
            timeout
        )

    finally:
        await _close_writer(writer)


async def _socks4_handshake(
    ip,
    port,
    target,
    use_domain,
    timeout
):
    writer = None

    try:
        reader, writer = await _open_proxy(ip, port, timeout)

        if use_domain:
            domain = target["host"].encode("idna")

            if not 1 <= len(domain) <= 255:
                return "rejected"

            destination = (
                b"\x00\x00\x00\x01"
                + b"\x00"
                + domain
                + b"\x00"
            )

        else:
            loop = asyncio.get_running_loop()

            addresses = await _await_io(
                loop.getaddrinfo(
                    target["host"],
                    target["port"],
                    family=socket.AF_INET,
                    type=socket.SOCK_STREAM
                ),
                timeout
            )

            if not addresses:
                return "rejected"

            destination_ip = ipaddress.IPv4Address(
                addresses[0][4][0]
            )

            destination = destination_ip.packed + b"\x00"

        request = (
            b"\x04\x01"
            + target["port"].to_bytes(2, "big")
            + destination
        )

        writer.write(request)
        await _await_io(writer.drain(), timeout)

        response = await _await_io(
            reader.readexactly(8),
            timeout
        )

        if response[0] != 0 or response[1] != 90:
            return "rejected"

        return await _establish_tls_tunnel(
            reader,
            writer,
            target,
            timeout
        )

    finally:
        await _close_writer(writer)


async def _probe_socks4(ip, port, target, timeout):
    statuses = set()

    for use_domain in (True, False):
        try:
            status = await _socks4_handshake(
                ip,
                port,
                target,
                use_domain,
                timeout
            )

            if status == "valid":
                return "valid"

            statuses.add(status)

        except asyncio.CancelledError:
            raise

        except asyncio.TimeoutError:
            statuses.add("timeout")

        except ssl.SSLError:
            statuses.add("tls_failed")

        except (
            OSError,
            ConnectionError,
            asyncio.IncompleteReadError,
            ValueError
        ):
            statuses.add("rejected")

        except Exception:
            statuses.add("error")

    for status in ("auth_required", "timeout", "tls_failed", "error"):
        if status in statuses:
            return status

    return "rejected"


async def validate_proxy(
    ip,
    port,
    protocol,
    timeout,
    validation_targets
):
    statuses = set()

    for target in validation_targets:
        try:
            if protocol == "http":
                status = await _probe_http(
                    ip,
                    port,
                    target,
                    timeout,
                    use_tls=False
                )

                if status == "rejected":
                    status = await _probe_http_forward(
                        ip,
                        port,
                        target,
                        timeout
                    )

            elif protocol == "https":
                status = await _probe_https(
                    ip,
                    port,
                    target,
                    timeout
                )

            elif protocol == "socks4":
                status = await _probe_socks4(
                    ip,
                    port,
                    target,
                    timeout
                )

            elif protocol == "socks5":
                status = await _probe_socks5(
                    ip,
                    port,
                    target,
                    timeout
                )

            else:
                return "rejected"

            if status == "valid":
                return "valid"

            statuses.add(status)

        except asyncio.CancelledError:
            raise

        except asyncio.TimeoutError:
            statuses.add("timeout")

        except ssl.SSLError:
            statuses.add("tls_failed")

        except (
            OSError,
            ConnectionError,
            asyncio.IncompleteReadError,
            ValueError
        ):
            statuses.add("rejected")

        except Exception:
            statuses.add("error")

    for status in ("auth_required", "timeout", "tls_failed", "error"):
        if status in statuses:
            return status

    return "rejected"


async def _run_tcp_scan(
    ips,
    ports,
    port_protocols,
    timeout,
    max_concurrent,
    batch_size,
    logger
):
    batches = [
        ips[start:start + batch_size]
        for start in range(0, len(ips), batch_size)
    ]

    queue = asyncio.Queue(maxsize=max_concurrent * 8)

    tcp_candidates = {
        protocol: set()
        for protocol in PROTOCOL_PORTS
    }

    total_checks = len(ips) * len(ports)
    completed = 0

    batch_expected = {
        index: len(batch) * len(ports)
        for index, batch in enumerate(batches, start=1)
    }

    batch_completed = {index: 0 for index in batch_expected}
    batch_found = {index: 0 for index in batch_expected}
    batch_started = {}
    batch_finished = {}

    async def producer():
        for batch_number, batch in enumerate(batches, start=1):
            if logger:
                logger.info(
                    "TCP queue | Batch %s/%s | IPs: %s",
                    batch_number,
                    len(batches),
                    len(batch)
                )

            for ip in batch:
                for port in ports:
                    await queue.put((batch_number, ip, port))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                batch_number, ip, port = job

                if batch_number not in batch_started:
                    batch_started[batch_number] = time.monotonic()

                is_open = await check_tcp(ip, port, timeout)

                if is_open:
                    entry = f"{ip}:{port}"
                    batch_found[batch_number] += 1

                    for protocol in port_protocols[port]:
                        tcp_candidates[protocol].add(entry)

                completed += 1
                batch_completed[batch_number] += 1

                if logger and completed % 5000 == 0:
                    logger.info(
                        "TCP progress: %s/%s | %.1f%%",
                        completed,
                        total_checks,
                        completed * 100 / total_checks
                    )

                if batch_completed[batch_number] == batch_expected[batch_number]:
                    batch_finished[batch_number] = time.monotonic()

                    if logger:
                        elapsed = (
                            batch_finished[batch_number]
                            - batch_started[batch_number]
                        )

                        logger.info(
                            "TCP Batch %s/%s completed | Checks: %s | "
                            "Candidates: %s | Elapsed: %.2fs",
                            batch_number,
                            len(batches),
                            batch_completed[batch_number],
                            batch_found[batch_number],
                            elapsed
                        )

            finally:
                queue.task_done()

    started = time.monotonic()

    workers = [
        asyncio.create_task(worker())
        for _ in range(max_concurrent)
    ]

    producer_task = asyncio.create_task(producer())

    try:
        await producer_task
        await asyncio.gather(*workers)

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

    elapsed = round(time.monotonic() - started, 3)

    batch_summaries = []

    for batch_number, batch in enumerate(batches, start=1):
        batch_start = batch_started.get(batch_number)
        batch_end = batch_finished.get(batch_number)

        batch_summaries.append({
            "batch": batch_number,
            "ips": len(batch),
            "checks": batch_completed[batch_number],
            "expected_checks": batch_expected[batch_number],
            "tcp_open_candidates": batch_found[batch_number],
            "elapsed_seconds": (
                round(batch_end - batch_start, 3)
                if batch_start is not None and batch_end is not None
                else None
            ),
            "completed": (
                batch_completed[batch_number]
                == batch_expected[batch_number]
            )
        })

    if logger:
        logger.info(
            "TCP discovery completed | Checks: %s/%s | "
            "Workers: %s | Duration: %.3fs",
            completed,
            total_checks,
            max_concurrent,
            elapsed
        )

    return tcp_candidates, elapsed, batch_summaries


async def _run_validation(
    tcp_candidates,
    timeout,
    max_concurrent,
    validation_targets,
    logger
):
    jobs = []

    for protocol, entries in tcp_candidates.items():
        for entry in entries:
            ip, port = entry.rsplit(":", 1)
            jobs.append((protocol, ip, int(port), entry))

    results = {
        protocol: set()
        for protocol in PROTOCOL_PORTS
    }

    metric_names = (
        "tested",
        "valid",
        "auth_required",
        "rejected",
        "timeout",
        "tls_failed",
        "error"
    )

    metrics = {
        protocol: {name: 0 for name in metric_names}
        for protocol in PROTOCOL_PORTS
    }

    if not jobs:
        return results, metrics, 0.0

    worker_count = min(max_concurrent, MAX_WORKERS, len(jobs))
    queue = asyncio.Queue(maxsize=max(100, worker_count * 8))
    completed = 0
    total = len(jobs)

    async def producer():
        for job in jobs:
            await queue.put(job)

        for _ in range(worker_count):
            await queue.put(None)

    async def worker():
        nonlocal completed

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                protocol, ip, port, entry = job
                context_token = DIAG_CONTEXT.set(
                    f"{protocol.upper()} {ip}:{port}"
                )

                try:
                    status = await validate_proxy(
                        ip,
                        port,
                        protocol,
                        timeout,
                        validation_targets
                    )

                except asyncio.CancelledError:
                    raise

                except Exception as exc:
                    status = "error"

                    if logger:
                        logger.debug(
                            "Validation worker error | Endpoint: %s | Error: %s",
                            DIAG_CONTEXT.get(),
                            exc
                        )

                finally:
                    DIAG_CONTEXT.reset(context_token)

                if status not in metrics[protocol]:
                    status = "error"

                metrics[protocol]["tested"] += 1
                metrics[protocol][status] += 1

                if status == "valid":
                    results[protocol].add(entry)

                completed += 1

                if logger and completed % 250 == 0:
                    logger.info(
                        "Validation progress: %s/%s | %.1f%%",
                        completed,
                        total,
                        completed * 100 / total
                    )

            finally:
                queue.task_done()

    started = time.monotonic()

    workers = [
        asyncio.create_task(worker())
        for _ in range(worker_count)
    ]

    producer_task = asyncio.create_task(producer())

    try:
        await producer_task
        await asyncio.gather(*workers)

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

    elapsed = round(time.monotonic() - started, 3)

    if logger:
        logger.info(
            "Protocol validation completed | Tested: %s | "
            "Valid protocol matches: %s | Workers: %s | Duration: %.3fs",
            completed,
            sum(len(entries) for entries in results.values()),
            worker_count,
            elapsed
        )

    return results, metrics, elapsed


async def scan_proxies(
    ips,
    timeout=1.5,
    max_concurrent=400,
    batch_size=500,
    validation_targets=None,
    logger=None
):
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if not 1 <= max_concurrent <= MAX_WORKERS:
        raise ValueError(
            f"max_concurrent must be between 1 and {MAX_WORKERS}"
        )

    if batch_size < 1:
        raise ValueError("batch_size must be greater than zero")

    if not ips:
        raise ValueError("No IP addresses supplied for scanning")

    targets = normalize_validation_targets(
        validation_targets or DEFAULT_VALIDATION_TARGETS
    )

    port_protocols = {}

    for protocol, protocol_ports in PROTOCOL_PORTS.items():
        for port in protocol_ports:
            port_protocols.setdefault(port, []).append(protocol)

    ports = sorted(port_protocols)
    logger_token = DIAG_LOGGER.set(logger)

    if logger:
        loop = asyncio.get_running_loop()

        def diagnostic_exception_handler(loop, context):
            exception = context.get("exception")

            logger.error(
                "ASYNCIO CALLBACK ERROR | Endpoint: %s | Stage: %s | "
                "Message: %s | Protocol: %r | Transport: %r",
                DIAG_CONTEXT.get(),
                DIAG_STAGE.get(),
                context.get("message", "Unknown asyncio error"),
                context.get("protocol"),
                context.get("transport"),
                exc_info=(
                    type(exception),
                    exception,
                    exception.__traceback__
                ) if exception else None
            )

        loop.set_exception_handler(diagnostic_exception_handler)

    try:
        if logger:
            logger.info(
                "Discovery configuration | IPs: %s | Unique ports: %s | "
                "TCP checks: %s | Workers: %s | Timeout: %ss | Targets: %s",
                len(ips),
                len(ports),
                len(ips) * len(ports),
                max_concurrent,
                timeout,
                len(targets)
            )

        started = time.monotonic()

        tcp_candidates, tcp_elapsed, batch_summaries = await _run_tcp_scan(
            ips=ips,
            ports=ports,
            port_protocols=port_protocols,
            timeout=timeout,
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            logger=logger
        )

        validation_results, validation_metrics, validation_elapsed = (
            await _run_validation(
                tcp_candidates=tcp_candidates,
                timeout=timeout,
                max_concurrent=max_concurrent,
                validation_targets=targets,
                logger=logger
            )
        )

        total_elapsed = round(time.monotonic() - started, 3)

        tcp_open_unique_endpoints = len(
            set().union(*tcp_candidates.values())
        )

        metrics = {
            "unique_ports": len(ports),
            "tcp_checks": len(ips) * len(ports),
            "tcp_open_candidates": {
                protocol: len(entries)
                for protocol, entries in tcp_candidates.items()
            },
            "tcp_open_unique_endpoints": tcp_open_unique_endpoints,
            "validation": validation_metrics,
            "tcp_scan_seconds": tcp_elapsed,
            "validation_seconds": validation_elapsed,
            "total_scan_seconds": total_elapsed,
            "validation_targets": targets
        }

        final_results = {
            protocol: sorted(entries)
            for protocol, entries in validation_results.items()
        }

        return final_results, total_elapsed, batch_summaries, metrics

    finally:
        DIAG_LOGGER.reset(logger_token)


def update_output_file(path, new_entries, max_bytes):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    if max_bytes < 1:
        raise ValueError("max_bytes must be greater than zero")

    existing = []

    if path.exists():
        existing = [
            line.strip()
            for line in path.read_text(
                encoding="utf-8",
                errors="replace"
            ).splitlines()
            if line.strip()
        ]

    entries = deque()
    seen = set()
    current_size = 0

    for entry in existing:
        if entry in seen:
            continue

        entry_size = len(entry.encode("utf-8")) + 1

        if entry_size > max_bytes:
            continue

        seen.add(entry)
        entries.append(entry)
        current_size += entry_size

    added = 0

    for entry in new_entries:
        entry = str(entry).strip()

        if not entry or entry in seen:
            continue

        entry_size = len(entry.encode("utf-8")) + 1

        if entry_size > max_bytes:
            continue

        seen.add(entry)
        entries.append(entry)
        current_size += entry_size
        added += 1

    removed = 0

    while entries and current_size > max_bytes:
        oldest = entries.popleft()
        current_size -= len(oldest.encode("utf-8")) + 1
        seen.discard(oldest)
        removed += 1

    temporary = path.with_suffix(path.suffix + ".tmp")

    with open(temporary, "w", encoding="utf-8", newline="\n") as file:
        for entry in entries:
            file.write(entry + "\n")

        file.flush()
        os.fsync(file.fileno())

    os.replace(temporary, path)

    return {
        "total": len(entries),
        "added": added,
        "removed": removed,
        "size_bytes": current_size
    }


def run_proxy_scan(
    normalized_cidrs_file,
    output_dir,
    max_ips=10000,
    timeout=1.5,
    max_concurrent=400,
    max_file_size_mb=5,
    batch_size=500,
    validation_targets=None,
    logger=None
):
    started = time.monotonic()
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if max_ips < 1:
        raise ValueError("max_ips must be greater than zero")

    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if not 1 <= max_concurrent <= MAX_WORKERS:
        raise ValueError(
            f"max_concurrent must be between 1 and {MAX_WORKERS}"
        )

    if batch_size < 1:
        raise ValueError("batch_size must be greater than zero")

    if max_file_size_mb <= 0:
        raise ValueError("max_file_size_mb must be greater than zero")

    targets = normalize_validation_targets(
        validation_targets or DEFAULT_VALIDATION_TARGETS
    )

    stage_times = {}
    stage_started = time.monotonic()

    ips = sample_ips(normalized_cidrs_file, max_ips=max_ips)

    stage_times["sampling_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    if logger:
        logger.info(
            "Stage 1: IP sampling completed | Selected: %s",
            len(ips)
        )

    if not ips:
        raise RuntimeError("No IPv4 addresses available for scanning")

    stage_started = time.monotonic()

    results, scan_elapsed, batch_summaries, scan_metrics = asyncio.run(
        scan_proxies(
            ips=ips,
            timeout=timeout,
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            validation_targets=targets,
            logger=logger
        )
    )

    stage_times["discovery_and_validation_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    stage_times["tcp_scan_seconds"] = scan_metrics["tcp_scan_seconds"]
    stage_times["validation_seconds"] = scan_metrics["validation_seconds"]

    if logger:
        logger.info(
            "Stage 2: Discovery and validation completed | Duration: %.3fs",
            scan_elapsed
        )

    stage_started = time.monotonic()
    max_bytes = int(max_file_size_mb * 1024 * 1024)

    tcp_open_total = sum(scan_metrics["tcp_open_candidates"].values())
    tcp_open_unique = scan_metrics["tcp_open_unique_endpoints"]

    valid_unique = len(
        set().union(*[set(entries) for entries in results.values()])
    )

    total_protocol_matches = sum(
        len(entries)
        for entries in results.values()
    )

    summary = {
        "sampled_ips": len(ips),
        "scan_timeout_seconds": timeout,
        "max_concurrent": max_concurrent,
        "batch_size": batch_size,
        "batch_count": len(batch_summaries),
        "unique_ports": scan_metrics["unique_ports"],
        "tcp_checks": scan_metrics["tcp_checks"],
        "tcp_open_candidates": tcp_open_total,
        "tcp_open_unique_endpoints": tcp_open_unique,
        "validated_unique_proxies": valid_unique,
        "total_protocol_matches": total_protocol_matches,
        "scan_elapsed_seconds": scan_elapsed,
        "max_file_size_mb": max_file_size_mb,
        "validation_targets": targets,
        "detection_method": (
            "TCP discovery, protocol handshake, TLS tunnel and "
            "HTTP response validation"
        ),
        "protocols": {},
        "total_found": valid_unique,
        "unique_candidates": valid_unique,
        "tcp_candidate_details": scan_metrics["tcp_open_candidates"],
        "validation_details": scan_metrics["validation"],
        "batches": batch_summaries
    }

    for protocol in PROTOCOL_PORTS:
        output_file = output_dir / f"{protocol}.txt"

        storage = update_output_file(
            output_file,
            results[protocol],
            max_bytes
        )

        protocol_metrics = scan_metrics["validation"][protocol]

        summary["protocols"][protocol] = {
            "tcp_open_candidates": (
                scan_metrics["tcp_open_candidates"][protocol]
            ),
            "validation_tested": protocol_metrics["tested"],
            "validated": len(results[protocol]),
            "auth_required": protocol_metrics["auth_required"],
            "rejected": protocol_metrics["rejected"],
            "timeouts": protocol_metrics["timeout"],
            "tls_failed": protocol_metrics["tls_failed"],
            "errors": protocol_metrics["error"],
            "added": storage["added"],
            "removed_oldest": storage["removed"],
            "stored": storage["total"],
            "size_bytes": storage["size_bytes"]
        }

        if logger:
            logger.info(
                "%s | TCP candidates: %s | Validated: %s | "
                "TLS failed: %s | Added: %s | Stored: %s | Removed: %s",
                protocol.upper(),
                scan_metrics["tcp_open_candidates"][protocol],
                len(results[protocol]),
                protocol_metrics["tls_failed"],
                storage["added"],
                storage["total"],
                storage["removed"]
            )

    stage_times["storage_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    summary["stage_times"] = stage_times
    summary["total_elapsed_seconds"] = round(
        time.monotonic() - started,
        3
    )

    temporary = output_dir / "proxy_scan_summary.json.tmp"

    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(
            summary,
            file,
            ensure_ascii=False,
            indent=2
        )

        file.write("\n")
        file.flush()
        os.fsync(file.fileno())

    os.replace(
        temporary,
        output_dir / "proxy_scan_summary.json"
    )

    if logger:
        logger.info("Stage 3: Storage completed")

        logger.info(
            "Proxy discovery completed | IPs: %s | TCP checks: %s | "
            "TCP candidates: %s | Unique TCP endpoints: %s | "
            "Validated unique proxies: %s | Protocol matches: %s | "
            "Duration: %.3fs",
            len(ips),
            scan_metrics["tcp_checks"],
            tcp_open_total,
            tcp_open_unique,
            valid_unique,
            total_protocol_matches,
            summary["total_elapsed_seconds"]
        )

    return summary
