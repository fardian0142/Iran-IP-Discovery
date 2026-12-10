
import asyncio
import time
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
    ]
}


async def check_tcp(ip, port, timeout):
    writer = None

    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout
        )
        return True

    except asyncio.CancelledError:
        raise

    except Exception:
        return False

    finally:
        if writer is not None:
            try:
                transport = writer.transport

                if transport and not transport.is_closing():
                    transport.abort()
            except Exception:
                pass


async def run_tcp_scan(
    ips,
    timeout=1.5,
    max_concurrent=400,
    batch_size=500,
    logger=None,
    cache=None
):
    if (
        not isinstance(max_concurrent, int)
        or isinstance(max_concurrent, bool)
        or max_concurrent < 1
    ):
        raise ValueError("max_concurrent must be a positive integer")

    if (
        not isinstance(batch_size, int)
        or isinstance(batch_size, bool)
        or batch_size < 1
    ):
        raise ValueError("batch_size must be a positive integer")

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number")

    if not ips:
        return {
            "candidates": [],
            "protocol_candidates": {
                protocol: []
                for protocol in PROTOCOL_PORTS
            },
            "total_checks": 0,
            "actual_checks": 0,
            "skipped_cached": 0,
            "open_endpoints": 0,
            "elapsed_seconds": 0
        }

    ports = sorted({
        port
        for values in PROTOCOL_PORTS.values()
        for port in values
    })

    port_protocols = {}

    for protocol, protocol_ports in PROTOCOL_PORTS.items():
        for port in protocol_ports:
            port_protocols.setdefault(port, set()).add(protocol)

    queue = asyncio.Queue(maxsize=max_concurrent * 8)

    candidates = set()
    protocol_candidates = {
        protocol: set()
        for protocol in PROTOCOL_PORTS
    }

    total_checks = len(ips) * len(ports)
    completed = 0
    actual_checks = 0
    skipped_cached = 0
    opened = 0
    started = time.monotonic()

    batches = [
        ips[index:index + batch_size]
        for index in range(0, len(ips), batch_size)
    ]

    async def producer():
        for batch_number, batch in enumerate(batches, start=1):
            if logger:
                logger.info(
                    "TCP batch started | Batch: %s/%s | IPs: %s",
                    batch_number,
                    len(batches),
                    len(batch)
                )

            for ip in batch:
                for port in ports:
                    await queue.put((ip, port))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed, actual_checks, skipped_cached, opened

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port = job

                if cache and cache.is_blocked(
                    scope="tcp",
                    ip=ip,
                    port=port
                ):
                    skipped_cached += 1

                else:
                    actual_checks += 1

                    is_open = await check_tcp(
                        ip,
                        port,
                        timeout
                    )

                    if is_open:
                        endpoint = f"{ip}:{port}"
                        candidates.add(endpoint)
                        opened += 1

                        for protocol in port_protocols[port]:
                            protocol_candidates[protocol].add(endpoint)

                    elif cache:
                        cache.mark_failed(
                            scope="tcp",
                            ip=ip,
                            port=port,
                            reason="tcp_connection_failed"
                        )

                completed += 1

                if logger and completed % 5000 == 0:
                    logger.info(
                        "TCP progress | Processed: %s/%s | Actual checks: %s | Cached skips: %s | Open: %s",
                        completed,
                        total_checks,
                        actual_checks,
                        skipped_cached,
                        opened
                    )

            finally:
                queue.task_done()

    workers = [
        asyncio.create_task(worker())
        for _ in range(max_concurrent)
    ]

    producer_task = asyncio.create_task(producer())

    try:
        await producer_task
        await queue.join()
        await asyncio.gather(*workers)

    except BaseException:
        producer_task.cancel()

        for worker_task in workers:
            worker_task.cancel()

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

    result = {
        "candidates": sorted(candidates),
        "protocol_candidates": {
            protocol: sorted(values)
            for protocol, values in protocol_candidates.items()
        },
        "total_checks": total_checks,
        "actual_checks": actual_checks,
        "skipped_cached": skipped_cached,
        "open_endpoints": len(candidates),
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "TCP completed | Planned: %s | Actual checks: %s | Cached skips: %s | Unique open endpoints: %s | Duration: %ss",
            total_checks,
            actual_checks,
            skipped_cached,
            len(candidates),
            elapsed
        )

    return result


def save_tcp_results(result, output_dir):
    output_dir = Path(output_dir)
    tcp_dir = output_dir / "tcp"
    tcp_dir.mkdir(parents=True, exist_ok=True)

    path = tcp_dir / "tcp_open.txt"
    temporary = path.with_suffix(".tmp")

    with open(temporary, "w", encoding="utf-8") as file:
        for endpoint in result["candidates"]:
            file.write(endpoint + "\n")

    temporary.replace(path)

    return path
