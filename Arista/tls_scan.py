import asyncio
import ipaddress
import json
import math
import os
import re
import ssl
import time
from pathlib import Path


MAX_TLS_CONCURRENCY = 1000
QUEUE_MULTIPLIER = 4
LOG_PROGRESS_INTERVAL = 250


def build_tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        context.set_alpn_protocols(["h2", "http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass

    return context


def normalize_sni_host(value):
    if not isinstance(value, str):
        return None

    host = value.strip().rstrip(".")

    if (
        not host
        or len(host) > 253
        or any(char in host for char in "/:@?#")
        or any(char.isspace() for char in host)
    ):
        return None

    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None

    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass

    labels = host.split(".")

    if any(
        not label
        or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        return None

    return host


def normalize_sni_hosts(validation_targets):
    hosts = []
    seen = set()

    if isinstance(validation_targets, (list, tuple)):
        for target in validation_targets:
            if not isinstance(target, dict):
                continue

            host = normalize_sni_host(target.get("host"))

            if host and host not in seen:
                seen.add(host)
                hosts.append(host)

    if not hosts:
        hosts = [
            "www.cloudflare.com",
            "www.google.com"
        ]

    return hosts


def normalize_tls_endpoints(tcp_candidates):
    endpoints = set()

    if not isinstance(tcp_candidates, (list, tuple, set)):
        return []

    for endpoint in tcp_candidates:
        if not isinstance(endpoint, str):
            continue

        endpoint = endpoint.strip()

        if not endpoint or any(ord(char) < 32 for char in endpoint):
            continue

        try:
            ip_text, port_text = endpoint.rsplit(":", 1)
            ip = str(ipaddress.IPv4Address(ip_text))
            port = int(port_text)

            if not 1 <= port <= 65535:
                continue

            endpoints.add((ip, port))

        except (ValueError, AttributeError):
            continue

    return sorted(
        endpoints,
        key=lambda item: (
            int(ipaddress.IPv4Address(item[0])),
            item[1]
        )
    )


async def probe_tls(ip, port, sni, timeout):
    writer = None

    try:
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

        tls_version = ssl_object.version()

        if not tls_version:
            return None

        cipher = ssl_object.cipher()

        try:
            certificate = ssl_object.getpeercert() or {}
        except (ssl.SSLError, ValueError):
            certificate = {}

        try:
            certificate_binary = ssl_object.getpeercert(
                binary_form=True
            )
            certificate_size = (
                len(certificate_binary)
                if certificate_binary
                else 0
            )
        except (ssl.SSLError, ValueError):
            certificate_size = 0

        return {
            "ip": ip,
            "port": port,
            "sni": sni,
            "tls_version": tls_version,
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
    if (
        not isinstance(max_concurrent, int)
        or isinstance(max_concurrent, bool)
        or not 1 <= max_concurrent <= MAX_TLS_CONCURRENCY
    ):
        raise ValueError(
            f"max_concurrent must be between 1 and {MAX_TLS_CONCURRENCY}"
        )

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive finite number")

    timeout = float(timeout)
    started = time.monotonic()

    sni_hosts = normalize_sni_hosts(validation_targets)
    endpoints = normalize_tls_endpoints(tcp_candidates)

    total = len(endpoints) * len(sni_hosts)
    queue = asyncio.Queue(
        maxsize=max_concurrent * QUEUE_MULTIPLIER
    )

    results = {}
    processed_checks = 0
    actual_checks = 0

    async def producer():
        for endpoint in endpoints:
            await queue.put(endpoint)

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
                        timeout
                    )

                    processed_checks += 1

                    if result:
                        results[f"{ip}:{port}"] = result
                        break

                    if (
                        logger
                        and processed_checks % LOG_PROGRESS_INTERVAL == 0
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
        raise ValueError("TLS result must be a dictionary")

    results = result.get("results")

    if not isinstance(results, list):
        raise ValueError("TLS result must contain a results list")

    output_dir = Path(output_dir)
    tls_dir = output_dir / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)

    text_path = tls_dir / "tls_open.txt"
    json_path = tls_dir / "tls_details.json"

    text_temp = text_path.with_name(
        f"{text_path.name}.tmp"
    )
    json_temp = json_path.with_name(
        f"{json_path.name}.tmp"
    )

    try:
        with open(text_temp, "w", encoding="utf-8", newline="\n") as file:
            for item in results:
                if not isinstance(item, dict):
                    continue

                ip = item.get("ip")
                port = item.get("port")

                if not isinstance(ip, str):
                    continue

                try:
                    ip = str(ipaddress.IPv4Address(ip))
                    port = int(port)
                except (ValueError, TypeError):
                    continue

                if not 1 <= port <= 65535:
                    continue

                file.write(f"{ip}:{port}\n")

            file.flush()
            os.fsync(file.fileno())

        with open(json_temp, "w", encoding="utf-8", newline="\n") as file:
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

        os.replace(text_temp, text_path)
        os.replace(json_temp, json_path)

    finally:
        for temp_path in (text_temp, json_temp):
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass

    return text_path, json_path
