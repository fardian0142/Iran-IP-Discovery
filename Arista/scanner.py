
import asyncio
import ipaddress
import json
import os
import random
import time
from collections import deque
from pathlib import Path


PROTOCOL_PORTS = {
    "http": [80, 8080, 3128, 8000, 8888, 8081, 8118, 9090],
    "https": [443, 8443, 9443, 4443],
    "socks4": [1080, 1081, 4145, 9050],
    "socks5": [1080, 1081, 1088, 9050, 9150],
}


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

            if network.prefixlen >= 31:
                usable = network.num_addresses
            else:
                usable = network.num_addresses - 2

            if usable > 0:
                networks.append((network, usable))

    if not networks:
        return []

    rng = random.SystemRandom()
    rng.shuffle(networks)

    total_available = sum(
        count for _, count in networks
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
                await writer.wait_closed()
            except Exception:
                pass


async def scan_proxies(
    ips,
    timeout=1.5,
    max_concurrent=400,
    batch_size=500,
    logger=None
):
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if max_concurrent < 1:
        raise ValueError("max_concurrent must be greater than zero")

    if batch_size < 1:
        raise ValueError("batch_size must be greater than zero")

    if not ips:
        raise ValueError("No IP addresses supplied for scanning")

    port_protocols = {}

    for protocol, protocol_ports in PROTOCOL_PORTS.items():
        for port in protocol_ports:
            port_protocols.setdefault(port, []).append(protocol)

    ports = sorted(port_protocols)

    batches = [
        ips[start:start + batch_size]
        for start in range(0, len(ips), batch_size)
    ]

    results = {
        protocol: set()
        for protocol in PROTOCOL_PORTS
    }

    queue = asyncio.Queue(
        maxsize=max_concurrent * 4
    )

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
                    "Queued Batch %s/%s | IPs: %s",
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

                    if logger:
                        logger.info(
                            "Worker %s started Batch %s",
                            worker_id,
                            batch_number
                        )

                is_open = await check_tcp(
                    ip,
                    port,
                    timeout
                )

                if is_open:
                    entry = f"{ip}:{port}"

                    for protocol in port_protocols[port]:
                        if entry not in results[protocol]:
                            results[protocol].add(entry)
                            batch_found[batch_number] += 1

                            if logger:
                                logger.debug(
                                    "OPEN %s candidate: %s",
                                    protocol.upper(),
                                    entry
                                )

                completed += 1
                batch_completed[batch_number] += 1

                if logger and completed % 5000 == 0:
                    logger.info(
                        "Overall progress: %s/%s checks",
                        completed,
                        total_checks
                    )

                if (
                    batch_completed[batch_number]
                    == batch_expected[batch_number]
                ):
                    batch_finished[batch_number] = time.monotonic()

                    batch_elapsed = round(
                        batch_finished[batch_number]
                        - batch_started[batch_number],
                        2
                    )

                    if logger:
                        logger.info(
                            "Completed Batch %s/%s | Checks: %s | "
                            "Candidates: %s | Time: %s seconds",
                            batch_number,
                            len(batches),
                            batch_completed[batch_number],
                            batch_found[batch_number],
                            batch_elapsed
                        )

            finally:
                queue.task_done()

    started = time.monotonic()

    workers = [
        asyncio.create_task(worker(worker_id))
        for worker_id in range(1, max_concurrent + 1)
    ]

    producer_task = asyncio.create_task(producer())

    try:
        await producer_task
        await asyncio.gather(*workers)

    except Exception:
        for task in workers:
            task.cancel()

        producer_task.cancel()

        await asyncio.gather(
            *workers,
            producer_task,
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
            "candidates": batch_found[batch_number],
            "elapsed_seconds": (
                round(batch_end - batch_start, 2)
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
            "TCP scan completed | Checks: %s/%s | Batches: %s | "
            "Workers: %s | Time: %s seconds",
            completed,
            total_checks,
            len(batches),
            max_concurrent,
            elapsed
        )

    final_results = {
        protocol: sorted(entries)
        for protocol, entries in results.items()
    }

    return final_results, elapsed, batch_summaries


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

    results, scan_elapsed, batch_summaries = asyncio.run(
        scan_proxies(
            ips=ips,
            timeout=timeout,
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            logger=logger
        )
    )

    stage_times["tcp_scan_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    if logger:
        logger.info(
            "Stage 2: TCP scan completed | Duration: %s seconds",
            scan_elapsed
        )

    stage_started = time.monotonic()

    max_bytes = int(
        max_file_size_mb * 1024 * 1024
    )

    summary = {
        "sampled_ips": len(ips),
        "scan_timeout_seconds": timeout,
        "max_concurrent": max_concurrent,
        "batch_size": batch_size,
        "batch_count": len(batch_summaries),
        "scan_elapsed_seconds": scan_elapsed,
        "max_file_size_mb": max_file_size_mb,
        "detection_method": "TCP connection only; protocol not verified",
        "protocols": {},
        "total_found": 0,
        "unique_candidates": len(
            set().union(*[
                set(entries)
                for entries in results.values()
            ])
        ),
        "batches": batch_summaries
    }

    for protocol in PROTOCOL_PORTS:
        output_file = output_dir / f"{protocol}.txt"

        storage = update_output_file(
            output_file,
            results[protocol],
            max_bytes
        )

        summary["protocols"][protocol] = {
            "new_candidates": len(results[protocol]),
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
                "%s | New: %s | Stored: %s | Removed: %s | Size: %s bytes",
                protocol.upper(),
                len(results[protocol]),
                storage["total"],
                storage["removed"],
                storage["size_bytes"]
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
            "Proxy scan pipeline completed | IPs: %s | "
            "Checks: %s | Candidates: %s | Duration: %s seconds",
            len(ips),
            len(ips) * len({
                port
                for ports in PROTOCOL_PORTS.values()
                for port in ports
            }),
            summary["total_found"],
            summary["total_elapsed_seconds"]
        )

    return summary
