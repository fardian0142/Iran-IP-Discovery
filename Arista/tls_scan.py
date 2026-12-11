
import asyncio
import ipaddress
import json
import math
import os
import ssl
import time
from pathlib import Path


DEFAULT_SNI_HOSTS = (
    "www.cloudflare.com",
    "www.google.com"
)


def normalize_timeout(timeout):
    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive finite number")

    return float(timeout)


def normalize_concurrency(max_concurrent):
    if (
        not isinstance(max_concurrent, int)
        or isinstance(max_concurrent, bool)
        or not 1 <= max_concurrent <= 1000
    ):
        raise ValueError(
            "max_concurrent must be an integer between 1 and 1000"
        )

    return max_concurrent


def normalize_sni_host(host):
    if not isinstance(host, str):
        return None

    host = host.strip().rstrip(".")

    if (
        not host
        or len(host) > 253
        or any(char in host for char in "/:@?#\\")
        or any(char.isspace() for char in host)
    ):
        return None

    try:
        normalized = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None

    if len(normalized) > 253:
        return None

    labels = normalized.split(".")

    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or any(
            not (char.isalnum() or char == "-")
            for char in label
        )
        for label in labels
    ):
        return None

    try:
        ipaddress.ip_address(normalized)
        return None
    except ValueError:
        pass

    return normalized


def normalize_sni_hosts(validation_targets):
    hosts = []
    seen = set()

    if isinstance(validation_targets, (list, tuple)):
        for target in validation_targets:
            if not isinstance(target, dict):
                continue

            host = normalize_sni_host(target.get("host"))

            if host and host not in seen:
                hosts.append(host)
                seen.add(host)

    if not hosts:
        hosts = list(DEFAULT_SNI_HOSTS)

    return hosts


def normalize_endpoint(endpoint):
    if isinstance(endpoint, dict):
        ip = endpoint.get("ip")
        port = endpoint.get("port")

    elif isinstance(endpoint, (tuple, list)) and len(endpoint) == 2:
        ip, port = endpoint

    elif isinstance(endpoint, str):
        try:
            ip, port_text = endpoint.strip().rsplit(":", 1)
            if not port_text.isdigit():
                return None
            port = int(port_text)
        except (ValueError, AttributeError):
            return None

    else:
        return None

    try:
        normalized_ip = str(ipaddress.IPv4Address(str(ip).strip()))
    except (ValueError, TypeError):
        return None

    if (
        not isinstance(port, int)
        or isinstance(port, bool)
        or not 1 <= port <= 65535
    ):
        return None

    return normalized_ip, port


def normalize_endpoints(tcp_candidates):
    if isinstance(tcp_candidates, dict):
        candidates = tcp_candidates.get("candidates")

        if candidates is None:
            candidates = tcp_candidates.get("endpoints")

        if candidates is None:
            candidates = []

            for key in ("http", "https", "socks4", "socks5"):
                values = tcp_candidates.get(key)

                if values is None:
                    values = tcp_candidates.get(key.upper())

                if values is None:
                    continue

                if isinstance(values, (str, bytes)):
                    values = [values]

                candidates.extend(values)

    else:
        candidates = tcp_candidates

    if isinstance(candidates, (str, bytes)):
        candidates = [candidates]

    endpoints = set()

    for candidate in candidates or []:
        normalized = normalize_endpoint(candidate)

        if normalized is not None:
            endpoints.add(normalized)

    return sorted(
        endpoints,
        key=lambda item: (
            int(ipaddress.IPv4Address(item[0])),
            item[1]
        )
    )


def build_tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        context.set_alpn_protocols(["h2", "http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass

    return context


async def probe_tls(ip, port, sni, timeout, context=None):
    writer = None

    try:
        if context is None:
            context = build_tls_context()

        _, writer = await asyncio.wait_for(
            asyncio.open_connection(
                ip,
                port,
                ssl=context,
                server_hostname=sni,
                ssl_handshake_timeout=timeout
            ),
            timeout=timeout + 0.5
        )

        ssl_object = writer.get_extra_info("ssl_object")

        if ssl_object is None:
            return None

        certificate = ssl_object.getpeercert() or {}
        cipher = ssl_object.cipher()

        try:
            certificate_binary = ssl_object.getpeercert(
                binary_form=True
            )
            certificate_size = (
                len(certificate_binary)
                if certificate_binary
                else 0
            )
        except (OSError, ssl.SSLError, ValueError):
            certificate_size = 0

        return {
            "ip": ip,
            "port": port,
            "sni": sni,
            "tls_version": ssl_object.version(),
            "cipher": cipher[0] if cipher else None,
            "alpn": ssl_object.selected_alpn_protocol(),
            "certificate_size": certificate_size,
            "certificate_subject": certificate.get("subject", []),
            "certificate_issuer": certificate.get("issuer", []),
            "status": "tls_open"
        }

    except asyncio.CancelledError:
        raise

    except Exception:
        return None

    finally:
        if writer is not None:
            try:
                transport = writer.transport

                if transport and not transport.is_closing():
                    transport.abort()
            except Exception:
                pass


async def run_tls_scan(
    tcp_candidates,
    validation_targets,
    timeout=2.5,
    max_concurrent=150,
    logger=None
):
    timeout = normalize_timeout(timeout)
    max_concurrent = normalize_concurrency(max_concurrent)

    started = time.monotonic()
    sni_hosts = normalize_sni_hosts(validation_targets)
    endpoints = normalize_endpoints(tcp_candidates)

    total = len(endpoints) * len(sni_hosts)

    if not endpoints:
        elapsed = round(time.monotonic() - started, 3)

        output = {
            "results": [],
            "total_checks": 0,
            "processed_checks": 0,
            "actual_checks": 0,
            "planned_checks": 0,
            "tls_open": 0,
            "sni_hosts": sni_hosts,
            "elapsed_seconds": elapsed
        }

        if logger:
            logger.info("TLS scan skipped | No valid TCP candidates")

        return output

    context = build_tls_context()
    queue = asyncio.Queue(maxsize=max_concurrent * 4)

    results = {}
    processed_checks = 0
    actual_checks = 0

    async def producer():
        for ip, port in endpoints:
            await queue.put((ip, port))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal processed_checks, actual_checks

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port = job

                for sni in sni_hosts:
                    actual_checks += 1

                    result = await probe_tls(
                        ip,
                        port,
                        sni,
                        timeout,
                        context=context
                    )

                    processed_checks += 1

                    if result:
                        results[f"{ip}:{port}"] = result
                        break

                    if logger and (
                        processed_checks % 250 == 0
                        or processed_checks == total
                    ):
                        logger.info(
                            "TLS progress | Processed: %s/%s | Actual checks: %s | TLS endpoints: %s",
                            processed_checks,
                            total,
                            actual_checks,
                            len(results)
                        )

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

    output = {
        "results": list(results.values()),
        "total_checks": actual_checks,
        "processed_checks": processed_checks,
        "actual_checks": actual_checks,
        "planned_checks": total,
        "tls_open": len(results),
        "sni_hosts": sni_hosts,
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "TLS completed | Planned: %s | Processed: %s | Actual checks: %s | TLS endpoints: %s | Duration: %ss",
            total,
            processed_checks,
            actual_checks,
            len(results),
            elapsed
        )

    return output


def save_tls_results(result, output_dir):
    if not isinstance(result, dict):
        raise ValueError("result must be a dictionary")

    results = result.get("results")

    if not isinstance(results, list):
        raise ValueError("result.results must be a list")

    output_dir = Path(output_dir)
    tls_dir = output_dir / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)

    text_path = tls_dir / "tls_open.txt"
    json_path = tls_dir / "tls_details.json"

    text_temp = text_path.with_suffix(".tmp")
    json_temp = json_path.with_suffix(".tmp")

    try:
        with open(text_temp, "w", encoding="utf-8") as file:
            for item in results:
                if not isinstance(item, dict):
                    continue

                endpoint = normalize_endpoint(item)

                if endpoint is None:
                    continue

                file.write(f"{endpoint[0]}:{endpoint[1]}\n")

            file.flush()
            os.fsync(file.fileno())

        with open(json_temp, "w", encoding="utf-8") as file:
            json.dump(
                result,
                file,
                ensure_ascii=False,
                indent=2,
                allow_nan=False
            )
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        text_temp.replace(text_path)
        json_temp.replace(json_path)

    finally:
        for temp_path in (text_temp, json_temp):
            if temp_path.exists():
                temp_path.unlink()

    return text_path, json_path
