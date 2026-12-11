
import asyncio
import ipaddress
import json
import math
import os
import time
from pathlib import Path


CONFIG_PATH = Path(__file__).resolve().with_name("config.json")

SUPPORTED_PROTOCOLS = (
    "http",
    "https",
    "socks4",
    "socks5"
)

MAX_TCP_CONCURRENCY = 1000
QUEUE_MULTIPLIER = 8
LOG_PROGRESS_INTERVAL = 5000


def load_scan_config():
    try:
        with CONFIG_PATH.open("r", encoding="utf-8") as file:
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

    except OSError as error:
        raise RuntimeError(
            f"Unable to read configuration: {error}"
        ) from error


def validate_positive_number(value, name):
    if isinstance(value, bool):
        raise ValueError(
            f"{name} must be a positive finite number"
        )

    try:
        normalized = float(value)
    except (TypeError, ValueError, OverflowError) as error:
        raise ValueError(
            f"{name} must be a positive finite number"
        ) from error

    if not math.isfinite(normalized) or normalized <= 0:
        raise ValueError(
            f"{name} must be a positive finite number"
        )

    return normalized


def validate_positive_integer(value, name):
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 1
    ):
        raise ValueError(
            f"{name} must be a positive integer"
        )

    return value


def validate_concurrency(value, name):
    value = validate_positive_integer(
        value,
        name
    )

    if value > MAX_TCP_CONCURRENCY:
        raise ValueError(
            f"{name} cannot exceed {MAX_TCP_CONCURRENCY}"
        )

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
                f"Ports for {protocol} must be a list, tuple or set"
            )

        if not values:
            raise ValueError(
                f"Ports for {protocol} must not be empty"
            )

        ports = set()

        for port in values:
            if (
                isinstance(port, bool)
                or not isinstance(port, int)
                or not 1 <= port <= 65535
            ):
                raise ValueError(
                    f"Invalid port {port} for protocol {protocol}"
                )

            ports.add(port)

        normalized[protocol] = sorted(ports)

    return normalized


def normalize_ips(ips):
    if ips is None or isinstance(ips, (str, bytes, dict)):
        raise ValueError(
            "ips must be an iterable of IPv4 addresses"
        )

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

        if not value:
            raise ValueError(
                f"Invalid empty IP at index {index}"
            )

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
            asyncio.open_connection(
                host=ip,
                port=port
            ),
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

                if transport is not None and not transport.is_closing():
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
        raise ValueError(
            "config must be a dictionary"
        )

    if timeout is None:
        timeout = config.get(
            "proxy_scan_timeout_seconds"
        )

    if max_concurrent is None:
        max_concurrent = config.get(
            "proxy_scan_max_concurrent"
        )

    if batch_size is None:
        batch_size = config.get(
            "proxy_scan_batch_size"
        )

    if protocol_ports is None:
        protocol_ports = config.get(
            "proxy_scan_protocol_ports"
        )

    timeout = validate_positive_number(
        timeout,
        "timeout"
    )

    max_concurrent = validate_concurrency(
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

    protocol_candidates = {
        protocol: set()
        for protocol in protocol_ports
    }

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
            "elapsed_seconds": 0.0
        }

    ports = sorted({
        port
        for values in protocol_ports.values()
        for port in values
    })

    port_protocols = {}

    for protocol, protocol_values in protocol_ports.items():
        for port in protocol_values:
            port_protocols.setdefault(
                port,
                set()
            ).add(protocol)

    queue = asyncio.Queue(
        maxsize=max_concurrent * QUEUE_MULTIPLIER
    )

    candidates = set()

    total_checks = len(normalized_ips) * len(ports)

    completed = 0
    actual_checks = 0

    started = time.monotonic()

    async def producer():
        total_batches = (
            len(normalized_ips) + batch_size - 1
        ) // batch_size

        for batch_index, start in enumerate(
            range(
                0,
                len(normalized_ips),
                batch_size
            ),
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
                    await queue.put(
                        (ip, port)
                    )

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed
        nonlocal actual_checks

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

                if (
                    logger
                    and completed % LOG_PROGRESS_INTERVAL == 0
                ):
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
        asyncio.create_task(
            worker(),
            name=f"tcp-worker-{index}"
        )
        for index in range(max_concurrent)
    ]

    producer_task = asyncio.create_task(
        producer(),
        name="tcp-producer"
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

    sorted_candidates = sorted(
        candidates,
        key=lambda endpoint: (
            int(ipaddress.IPv4Address(endpoint.rsplit(":", 1)[0])),
            int(endpoint.rsplit(":", 1)[1])
        )
    )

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
            "TCP completed | Checks: %s | Actual checks: %s | Unique open endpoints: %s | Concurrency: %s | Duration: %ss",
            total_checks,
            actual_checks,
            len(sorted_candidates),
            max_concurrent,
            elapsed
        )

    return result


def validate_endpoint(endpoint):
    if not isinstance(endpoint, str):
        raise ValueError(
            "Invalid endpoint: expected a string"
        )

    if (
        not endpoint
        or endpoint != endpoint.strip()
        or any(
            ord(char) < 33 or ord(char) == 127
            for char in endpoint
        )
    ):
        raise ValueError(
            "Invalid empty or whitespace-padded endpoint"
        )

    host, separator, port_text = endpoint.rpartition(":")

    if not separator or not host or not port_text:
        raise ValueError(
            f"Invalid endpoint format: {endpoint}"
        )

    try:
        address = ipaddress.IPv4Address(host)
    except ValueError as error:
        raise ValueError(
            f"Invalid IPv4 endpoint: {endpoint}"
        ) from error

    if not port_text.isdecimal():
        raise ValueError(
            f"Invalid endpoint port: {endpoint}"
        )

    port = int(port_text)

    if not 1 <= port <= 65535:
        raise ValueError(
            f"Endpoint port outside valid range: {endpoint}"
        )

    return f"{address}:{port}"


def save_tcp_results(result, output_dir):
    if not isinstance(result, dict):
        raise ValueError(
            "result must be a dictionary"
        )

    candidates = result.get("candidates")

    if not isinstance(candidates, (list, tuple, set)):
        raise ValueError(
            "result candidates must be a list, tuple or set"
        )

    normalized = set()

    for endpoint in candidates:
        normalized.add(
            validate_endpoint(endpoint)
        )

    output_dir = Path(output_dir)

    tcp_dir = output_dir / "tcp"
    tcp_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    path = tcp_dir / "tcp_open.txt"
    temporary = path.with_suffix(
        path.suffix + ".tmp"
    )

    try:
        with temporary.open(
            "w",
            encoding="utf-8",
            newline="\n"
        ) as file:
            for endpoint in sorted(
                normalized,
                key=lambda value: (
                    int(ipaddress.IPv4Address(value.rsplit(":", 1)[0])),
                    int(value.rsplit(":", 1)[1])
                )
            ):
                file.write(
                    endpoint + "\n"
                )

            file.flush()
            os.fsync(file.fileno())

        temporary.replace(path)

    finally:
        temporary.unlink(missing_ok=True)

    return path
