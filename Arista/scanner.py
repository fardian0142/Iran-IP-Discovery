
import asyncio
import ipaddress
import json
import os
import random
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

VALIDATION_HOST = "example.com"
VALIDATION_PORT = 443
MAX_WORKERS = 2000


def sample_ips(normalized_cidrs_file, max_ips=10000):
    if max_ips < 1:
        raise ValueError("max_ips must be greater than zero")

    networks = []

    with open(
        normalized_cidrs_file,
        "r",
        encoding="utf-8"
    ) as file:
        for line in file:
            value = line.strip()

            if not value:
                continue

            try:
                network = ipaddress.ip_network(
                    value,
                    strict=True
                )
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

    total_available = sum(
        capacity for _, capacity in networks
    )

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

        share = max(
            1,
            (remaining + len(active) - 1) // len(active)
        )

        allocated = 0

        for index in active:
            capacity = (
                networks[index][1] - quotas[index]
            )

            amount = min(
                share,
                capacity,
                remaining - allocated
            )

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

        offsets = rng.sample(
            range(usable),
            quota
        )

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

        selected.extend(
            str(address) for address in addresses
        )

    rng.shuffle(selected)

    return selected[:target]


async def check_tcp(ip, port, timeout):
    writer = None

    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout
        )

        return True

    except (OSError, asyncio.TimeoutError):
        return False

    finally:
        if writer is not None:
            writer.close()

            try:
                await asyncio.wait_for(
                    writer.wait_closed(),
                    timeout=0.2
                )
            except Exception:
                pass


async def _open_proxy(ip, port, use_tls=False):
    if use_tls:
        context = ssl.SSLContext(
            ssl.PROTOCOL_TLS_CLIENT
        )
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        return await asyncio.open_connection(
            ip,
            port,
            ssl=context,
            server_hostname=None
        )

    return await asyncio.open_connection(
        ip,
        port
    )


async def _close_writer(writer):
    if writer is None:
        return

    writer.close()

    try:
        await asyncio.wait_for(
            writer.wait_closed(),
            timeout=0.2
        )
    except Exception:
        pass


async def _read_http_status(reader):
    line = await reader.readline()

    parts = line.decode(
        "latin-1",
        errors="replace"
    ).strip().split()

    if len(parts) < 2:
        return None

    if not parts[0].startswith("HTTP/"):
        return None

    try:
        return int(parts[1])
    except ValueError:
        return None


async def _probe_http(ip, port, use_tls=False):
    writer = None

    try:
        reader, writer = await _open_proxy(
            ip,
            port,
            use_tls=use_tls
        )

        request = (
            f"CONNECT {VALIDATION_HOST}:{VALIDATION_PORT} HTTP/1.1\r\n"
            f"Host: {VALIDATION_HOST}:{VALIDATION_PORT}\r\n"
            "Proxy-Connection: Keep-Alive\r\n"
            "User-Agent: Arista-Discovery/2.0\r\n"
            "\r\n"
        )

        writer.write(request.encode("ascii"))
        await writer.drain()

        await reader.readuntil(b"\r\n\r\n")

        status = await _read_http_status_from_buffer(
            reader,
            None
        )

        if status is None:
            return "rejected"

        if status == 200:
            return "valid"

        if status == 407:
            return "auth_required"

        if use_tls or status not in (403, 405, 501):
            return "rejected"

        await _close_writer(writer)
        writer = None

        reader, writer = await _open_proxy(
            ip,
            port
        )

        request = (
            f"GET http://{VALIDATION_HOST}/ HTTP/1.1\r\n"
            f"Host: {VALIDATION_HOST}\r\n"
            "Connection: close\r\n"
            "User-Agent: Arista-Discovery/2.0\r\n"
            "\r\n"
        )

        writer.write(request.encode("ascii"))
        await writer.drain()

        status_line = await reader.readline()

        parts = status_line.decode(
            "latin-1",
            errors="replace"
        ).strip().split()

        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            return "rejected"

        try:
            status = int(parts[1])
        except ValueError:
            return "rejected"

        if status == 407:
            return "auth_required"

        if 200 <= status < 400:
            return "valid"

        return "rejected"

    finally:
        await _close_writer(writer)


async def _read_http_status_from_buffer(reader, unused):
    return None


async def _consume_socks5_address(reader, address_type):
    if address_type == 1:
        await reader.readexactly(4)

    elif address_type == 3:
        length = (await reader.readexactly(1))[0]
        await reader.readexactly(length)

    elif address_type == 4:
        await reader.readexactly(16)

    else:
        raise ValueError("Unsupported SOCKS5 address type")

    await reader.readexactly(2)


async def _probe_socks5(ip, port):
    writer = None

    try:
        reader, writer = await asyncio.open_connection(
            ip,
            port
        )

        writer.write(b"\x05\x01\x00")
        await writer.drain()

        greeting = await reader.readexactly(2)

        if greeting[0] != 5:
            return "rejected"

        if greeting[1] == 2:
            return "auth_required"

        if greeting[1] != 0:
            return "rejected"

        domain = VALIDATION_HOST.encode("ascii")

        request = (
            b"\x05\x01\x00\x03"
            + bytes([len(domain)])
            + domain
            + VALIDATION_PORT.to_bytes(2, "big")
        )

        writer.write(request)
        await writer.drain()

        response = await reader.readexactly(4)

        if response[0] != 5:
            return "rejected"

        if response[1] != 0:
            return "rejected"

        await _consume_socks5_address(
            reader,
            response[3]
        )

        return "valid"

    finally:
        await _close_writer(writer)


async def _probe_socks4(ip, port):
    writer = None

    try:
        reader, writer = await asyncio.open_connection(
            ip,
            port
        )

        domain = VALIDATION_HOST.encode("ascii")

        request = (
            b"\x04\x01"
            + VALIDATION_PORT.to_bytes(2, "big")
            + b"\x00\x00\x00\x01"
            + b"\x00"
            + domain
            + b"\x00"
        )

        writer.write(request)
        await writer.drain()

        response = await reader.readexactly(8)

        if response[0] != 0:
            return "rejected"

        if response[1] == 90:
            return "valid"

        return "rejected"

    finally:
        await _close_writer(writer)


async def validate_proxy(ip, port, protocol, timeout):
    try:
        if protocol == "http":
            operation = _probe_http(
                ip,
                port,
                use_tls=False
            )

        elif protocol == "https":
            operation = _probe_http(
                ip,
                port,
                use_tls=True
            )

        elif protocol == "socks4":
            operation = _probe_socks4(
                ip,
                port
            )

        elif protocol == "socks5":
            operation = _probe_socks5(
                ip,
                port
            )

        else:
            return "rejected"

        return await asyncio.wait_for(
            operation,
            timeout=timeout
        )

    except asyncio.TimeoutError:
        return "timeout"

    except (OSError, asyncio.IncompleteReadError, ValueError):
        return "rejected"

    except Exception:
        return "error"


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

    queue = asyncio.Queue(
        maxsize=max_concurrent * 8
    )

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

    batch_completed = {
        index: 0
        for index in batch_expected
    }

    batch_found = {
        index: 0
        for index in batch_expected
    }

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
                    await queue.put(
                        (batch_number, ip, port)
                    )

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker(worker_id):
        nonlocal completed

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                batch_number, ip, port = job

                if batch_number not in batch_started:
                    batch_started[batch_number] = time.monotonic()

                is_open = await check_tcp(
                    ip,
                    port,
                    timeout
                )

                if is_open:
                    entry = f"{ip}:{port}"

                    for protocol in port_protocols[port]:
                        tcp_candidates[protocol].add(entry)
                        batch_found[batch_number] += 1

                completed += 1
                batch_completed[batch_number] += 1

                if logger and completed % 5000 == 0:
                    logger.info(
                        "TCP progress: %s/%s | %.1f%%",
                        completed,
                        total_checks,
                        completed * 100 / total_checks
                    )

                if (
                    batch_completed[batch_number]
                    == batch_expected[batch_number]
                ):
                    batch_finished[batch_number] = time.monotonic()

                    if logger:
                        elapsed = (
                            batch_finished[batch_number]
                            - batch_started[batch_number]
                        )

                        logger.info(
                            "TCP Batch %s/%s completed | "
                            "Checks: %s | Open candidates: %s | "
                            "Elapsed: %.2fs",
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
        asyncio.create_task(worker(worker_id))
        for worker_id in range(max_concurrent)
    ]

    producer_task = asyncio.create_task(producer())

    try:
        await producer_task
        await asyncio.gather(*workers)

    except Exception:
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
    logger
):
    jobs = []

    for protocol, entries in tcp_candidates.items():
        for entry in entries:
            ip, port = entry.rsplit(":", 1)

            jobs.append((
                protocol,
                ip,
                int(port),
                entry
            ))

    results = {
        protocol: set()
        for protocol in PROTOCOL_PORTS
    }

    metrics = {
        protocol: {
            "tested": 0,
            "valid": 0,
            "auth_required": 0,
            "rejected": 0,
            "timeout": 0,
            "error": 0
        }
        for protocol in PROTOCOL_PORTS
    }

    if not jobs:
        return results, metrics, 0.0

    worker_count = min(
        max_concurrent,
        400,
        len(jobs)
    )

    queue = asyncio.Queue(
        maxsize=max(100, worker_count * 8)
    )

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

                status = await validate_proxy(
                    ip,
                    port,
                    protocol,
                    timeout
                )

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

    except Exception:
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

    if logger:
        logger.info(
            "Protocol validation completed | "
            "Tested: %s | Valid: %s | Duration: %.3fs",
            completed,
            sum(
                len(entries)
                for entries in results.values()
            ),
            elapsed
        )

    return results, metrics, elapsed


async def scan_proxies(
    ips,
    timeout=1.5,
    max_concurrent=400,
    batch_size=500,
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

    port_protocols = {}

    for protocol, protocol_ports in PROTOCOL_PORTS.items():
        for port in protocol_ports:
            port_protocols.setdefault(
                port,
                []
            ).append(protocol)

    ports = sorted(port_protocols)

    if logger:
        logger.info(
            "Discovery configuration | IPs: %s | Unique ports: %s | "
            "TCP checks: %s | Workers: %s | Timeout: %ss",
            len(ips),
            len(ports),
            len(ips) * len(ports),
            max_concurrent,
            timeout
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
            logger=logger
        )
    )

    total_elapsed = round(
        time.monotonic() - started,
        3
    )

    metrics = {
        "unique_ports": len(ports),
        "tcp_checks": len(ips) * len(ports),
        "tcp_open_candidates": {
            protocol: len(entries)
            for protocol, entries in tcp_candidates.items()
        },
        "validation": validation_metrics,
        "tcp_scan_seconds": tcp_elapsed,
        "validation_seconds": validation_elapsed,
        "total_scan_seconds": total_elapsed
    }

    final_results = {
        protocol: sorted(entries)
        for protocol, entries in validation_results.items()
    }

    return (
        final_results,
        total_elapsed,
        batch_summaries,
        metrics
    )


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

        current_size -= (
            len(oldest.encode("utf-8")) + 1
        )

        seen.discard(oldest)
        removed += 1

    temporary = path.with_suffix(
        path.suffix + ".tmp"
    )

    with open(
        temporary,
        "w",
        encoding="utf-8",
        newline="\n"
    ) as file:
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

    stage_times = {}

    stage_started = time.monotonic()

    ips = sample_ips(
        normalized_cidrs_file,
        max_ips=max_ips
    )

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
        raise RuntimeError(
            "No IPv4 addresses available for scanning"
        )

    stage_started = time.monotonic()

    (
        results,
        scan_elapsed,
        batch_summaries,
        scan_metrics
    ) = asyncio.run(
        scan_proxies(
            ips=ips,
            timeout=timeout,
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            logger=logger
        )
    )

    stage_times["discovery_and_validation_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    stage_times["tcp_scan_seconds"] = scan_metrics[
        "tcp_scan_seconds"
    ]

    stage_times["validation_seconds"] = scan_metrics[
        "validation_seconds"
    ]

    if logger:
        logger.info(
            "Stage 2: Discovery and validation completed | "
            "Duration: %.3fs",
            scan_elapsed
        )

    stage_started = time.monotonic()

    max_bytes = int(
        max_file_size_mb * 1024 * 1024
    )

    tcp_open_total = sum(
        scan_metrics["tcp_open_candidates"].values()
    )

    valid_unique = len(
        set().union(*[
            set(entries)
            for entries in results.values()
        ])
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
        "validated_unique_proxies": valid_unique,
        "scan_elapsed_seconds": scan_elapsed,
        "max_file_size_mb": max_file_size_mb,
        "validation_target": (
            f"{VALIDATION_HOST}:{VALIDATION_PORT}"
        ),
        "detection_method": (
            "TCP discovery followed by protocol handshake "
            "and outbound CONNECT validation"
        ),
        "protocols": {},
        "total_found": 0,
        "unique_candidates": valid_unique,
        "tcp_candidate_details": (
            scan_metrics["tcp_open_candidates"]
        ),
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
            "errors": protocol_metrics["error"],
            "added": storage["added"],
            "removed_oldest": storage["removed"],
            "stored": storage["total"],
            "size_bytes": storage["size_bytes"]
        }

        summary["total_found"] += len(
            results[protocol]
        )

        if logger:
            logger.info(
                "%s | TCP candidates: %s | Validated: %s | "
                "Added: %s | Stored: %s | Removed: %s",
                protocol.upper(),
                scan_metrics["tcp_open_candidates"][protocol],
                len(results[protocol]),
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

    temporary = (
        output_dir / "proxy_scan_summary.json.tmp"
    )

    with open(
        temporary,
        "w",
        encoding="utf-8"
    ) as file:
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
        logger.info(
            "Stage 3: Storage completed"
        )

        logger.info(
            "Proxy discovery completed | IPs: %s | "
            "TCP checks: %s | TCP candidates: %s | "
            "Validated proxies: %s | Duration: %.3fs",
            len(ips),
            scan_metrics["tcp_checks"],
            tcp_open_total,
            valid_unique,
            summary["total_elapsed_seconds"]
        )

    return summary
