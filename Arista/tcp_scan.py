
import asyncio
import ipaddress
import json
import math
import time
from pathlib import Path


CONFIG_PATH = Path(__file__).resolve().with_name("config.json")
SUPPORTED_PROTOCOLS = ("http", "https", "socks4", "socks5")


def load_scan_config():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as file:
            config = json.load(file)

        if not isinstance(config, dict):
            raise ValueError("Invalid config structure")

        return config

    except FileNotFoundError as error:
        raise RuntimeError(
            f"Configuration file not found: {CONFIG_PATH}"
        ) from error

    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"Invalid JSON configuration: {error}"
        ) from error


def validate_positive_number(value, name):
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive finite number")

    return float(value)


def validate_positive_integer(value, name):
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 1
    ):
        raise ValueError(f"{name} must be a positive integer")

    return value


def normalize_protocol_ports(protocol_ports):
    if not isinstance(protocol_ports, dict) or not protocol_ports:
        raise ValueError(
            "protocol_ports must be a non-empty dictionary"
        )

    normalized = {}

    for protocol, values in protocol_ports.items():
        if protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(
                f"Unsupported protocol: {protocol}"
            )

        if not isinstance(values, (list, tuple, set)):
            raise ValueError(
                f"Ports for {protocol} must be a list"
            )

        if not values:
            raise ValueError(
                f"Ports for {protocol} must not be empty"
            )

        ports = set()

        for port in values:
            if (
                not isinstance(port, int)
                or isinstance(port, bool)
                or not 1 <= port <= 65535
            ):
                raise ValueError(
                    f"Invalid port {port} for protocol {protocol}"
                )

            ports.add(port)

        normalized[protocol] = sorted(ports)

    return normalized


def normalize_ips(ips):
    if ips is None or isinstance(ips, (str, bytes)):
        raise ValueError("ips must be an iterable of IPv4 addresses")

    normalized = []
    seen = set()

    try:
        iterator = iter(ips)
    except TypeError as error:
        raise ValueError(
            "ips must be an iterable of IPv4 addresses"
        ) from error

    for index, value in enumerate(iterator):
        if not isinstance(value, str):
            raise ValueError(
                f"Invalid IP at index {index}: expected a string"
            )

        value = value.strip()

        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise ValueError(
                f"Invalid IP at index {index}: {value}"
            ) from error

        if not isinstance(address, ipaddress.IPv4Address):
            raise ValueError(
                f"IPv6 address is not supported at index {index}: {value}"
            )

        normalized_ip = str(address)

        if normalized_ip not in seen:
            seen.add(normalized_ip)
            normalized.append(normalized_ip)

    return normalized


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
    timeout=None,
    max_concurrent=None,
    batch_size=None,
    logger=None,
    protocol_ports=None,
    config=None
):
    if config is None:
        config = load_scan_config()

    if not isinstance(config, dict):
        raise ValueError("config must be a dictionary")

    if timeout is None:
        timeout = config.get("proxy_scan_timeout_seconds")

    if max_concurrent is None:
        max_concurrent = config.get("proxy_scan_max_concurrent")

    if batch_size is None:
        batch_size = config.get("proxy_scan_batch_size")

    if protocol_ports is None:
        protocol_ports = config.get("proxy_scan_protocol_ports")

    timeout = validate_positive_number(
        timeout,
        "timeout"
    )

    max_concurrent = validate_positive_integer(
        max_concurrent,
        "max_concurrent"
    )

    batch_size = validate_positive_integer(
        batch_size,
        "batch_size"
    )

    protocol_ports = normalize_protocol_ports(
        protocol_ports
    )

    normalized_ips = normalize_ips(ips)

    if not normalized_ips:
        return {
            "candidates": [],
            "protocol_candidates": {
                protocol: []
                for protocol in protocol_ports
            },
            "total_checks": 0,
            "actual_checks": 0,
            "open_endpoints": 0,
            "elapsed_seconds": 0
        }

    ports = sorted({
        port
        for values in protocol_ports.values()
        for port in values
    })

    port_protocols = {}

    for protocol, protocol_values in protocol_ports.items():
        for port in protocol_values:
            port_protocols.setdefault(port, set()).add(protocol)

    queue = asyncio.Queue(
        maxsize=max_concurrent * 8
    )

    candidates = set()

    protocol_candidates = {
        protocol: set()
        for protocol in protocol_ports
    }

    total_checks = len(normalized_ips) * len(ports)

    completed = 0
    actual_checks = 0

    started = time.monotonic()

    async def producer():
        total_batches = (
            len(normalized_ips) + batch_size - 1
        ) // batch_size

        for batch_index, start in enumerate(
            range(0, len(normalized_ips), batch_size),
            start=1
        ):
            batch = normalized_ips[
                start:start + batch_size
            ]

            if logger:
                logger.info(
                    "TCP batch started | Batch: %s/%s | IPs: %s",
                    batch_index,
                    total_batches,
                    len(batch)
                )

            for ip in batch:
                for port in ports:
                    await queue.put((ip, port))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed, actual_checks

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port = job
                actual_checks += 1

                is_open = await check_tcp(
                    ip,
                    port,
                    timeout
                )

                if is_open:
                    endpoint = f"{ip}:{port}"

                    candidates.add(endpoint)

                    for protocol in port_protocols[port]:
                        protocol_candidates[protocol].add(
                            endpoint
                        )

                completed += 1

                if logger and completed % 5000 == 0:
                    logger.info(
                        "TCP progress | Processed: %s/%s | Actual checks: %s | Open: %s",
                        completed,
                        total_checks,
                        actual_checks,
                        len(candidates)
                    )

            finally:
                queue.task_done()

    workers = [
        asyncio.create_task(worker())
        for _ in range(max_concurrent)
    ]

    producer_task = asyncio.create_task(
        producer()
    )

    try:
        await asyncio.gather(
            producer_task,
            *workers
        )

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

    sorted_candidates = sorted(candidates)

    result = {
        "candidates": sorted_candidates,
        "protocol_candidates": {
            protocol: sorted(values)
            for protocol, values in protocol_candidates.items()
        },
        "total_checks": total_checks,
        "actual_checks": actual_checks,
        "open_endpoints": len(sorted_candidates),
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "TCP completed | Checks: %s | Actual checks: %s | Unique open endpoints: %s | Duration: %ss",
            total_checks,
            actual_checks,
            len(sorted_candidates),
            elapsed
        )

    return result


def save_tcp_results(result, output_dir):
    if not isinstance(result, dict):
        raise ValueError("result must be a dictionary")

    candidates = result.get("candidates")

    if not isinstance(candidates, (list, tuple, set)):
        raise ValueError(
            "result candidates must be a list, tuple or set"
        )

    output_dir = Path(output_dir)

    tcp_dir = output_dir / "tcp"
    tcp_dir.mkdir(parents=True, exist_ok=True)

    path = tcp_dir / "tcp_open.txt"
    temporary = path.with_suffix(".tmp")

    try:
        with open(
            temporary,
            "w",
            encoding="utf-8"
        ) as file:
            for endpoint in sorted(set(candidates)):
                if not isinstance(endpoint, str):
                    raise ValueError(
                        "Invalid endpoint in candidates"
                    )

                file.write(endpoint + "\n")

        temporary.replace(path)

    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except Exception:
            pass

        raise

    return path
