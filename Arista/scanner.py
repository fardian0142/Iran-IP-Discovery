import asyncio
import ipaddress
import json
import os
import random
import time
from collections import Counter, deque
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

    total_available = sum(count for _, count in networks)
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

        share = max(1, remaining // len(active))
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
    logger=None
):
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if max_concurrent < 1:
        raise ValueError("max_concurrent must be greater than zero")

    results = {
        protocol: []
        for protocol in PROTOCOL_PORTS
    }

    seen = {
        protocol: set()
        for protocol in PROTOCOL_PORTS
    }

    port_protocols = {}

    for protocol, ports in PROTOCOL_PORTS.items():
        for port in ports:
            port_protocols.setdefault(port, []).append(protocol)

    ports = sorted(port_protocols)

    queue = asyncio.Queue(maxsize=max_concurrent * 2)

    total_checks = len(ips) * len(ports)
    completed = 0

    async def producer():
        for ip in ips:
            for port in ports:
                await queue.put((ip, port))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port = job
                is_open = await check_tcp(ip, port, timeout)

                if is_open:
                    entry = f"{ip}:{port}"

                    for protocol in port_protocols[port]:
                        if entry not in seen[protocol]:
                            seen[protocol].add(entry)
                            results[protocol].append(entry)

                            if logger:
                                logger.info(
                                    "FOUND %s candidate: %s",
                                    protocol.upper(),
                                    entry
                                )

                completed += 1

                if logger and completed % 5000 == 0:
                    logger.info(
                        "TCP checks: %s/%s",
                        completed,
                        total_checks
                    )

            finally:
                queue.task_done()

    started = time.monotonic()

    producer_task = asyncio.create_task(producer())

    workers = [
        asyncio.create_task(worker())
        for _ in range(max_concurrent)
    ]

    await producer_task
    await asyncio.gather(*workers)

    elapsed = round(time.monotonic() - started, 2)

    if logger:
        logger.info(
            "TCP scan completed: %s checks in %s seconds",
            completed,
            elapsed
        )

    return results, elapsed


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

        seen.add(entry)
        entries.append(entry)
        current_size += len(entry.encode("utf-8")) + 1

    added = 0

    for entry in new_entries:
        if entry in seen:
            continue

        seen.add(entry)
        entries.append(entry)

        current_size += len(entry.encode("utf-8")) + 1
        added += 1

    removed = 0

    while entries and current_size > max_bytes:
        oldest = entries.popleft()
        current_size -= len(oldest.encode("utf-8")) + 1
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
    logger=None
):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    max_bytes = int(max_file_size_mb * 1024 * 1024)

    ips = sample_ips(
        normalized_cidrs_file,
        max_ips=max_ips
    )

    if logger:
        logger.info(
            "Selected %s unique IPs from normalized CIDRs",
            len(ips)
        )

    if not ips:
        raise RuntimeError("No IPv4 addresses available for scanning")

    results, elapsed = asyncio.run(
        scan_proxies(
            ips,
            timeout=timeout,
            max_concurrent=max_concurrent,
            logger=logger
        )
    )

    summary = {
        "sampled_ips": len(ips),
        "scan_timeout_seconds": timeout,
        "max_concurrent": max_concurrent,
        "scan_elapsed_seconds": elapsed,
        "max_file_size_mb": max_file_size_mb,
        "protocols": {},
        "total_found": 0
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

        summary["total_found"] += len(results[protocol])

        if logger:
            logger.info(
                "%s | New: %s | Stored: %s | Removed: %s | Size: %s bytes",
                protocol.upper(),
                len(results[protocol]),
                storage["total"],
                storage["removed"],
                storage["size_bytes"]
            )

    summary["unique_candidates"] = sum(
        len(set(entries))
        for entries in results.values()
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

    return summary
