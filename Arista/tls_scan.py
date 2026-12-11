import asyncio
import json
import os
import ssl
import tempfile
import time
from pathlib import Path


DEFAULT_SNI_HOSTS = (
    "www.cloudflare.com",
    "www.google.com"
)

DEFAULT_TLS_CONCURRENCY = 150
DEFAULT_TLS_TIMEOUT = 2.5


def build_tls_context(verify_certificate=False):
    context = ssl.create_default_context()

    if not verify_certificate:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        context.set_alpn_protocols(["h2", "http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass

    return context


def normalize_sni_hosts(validation_targets):
    hosts = []

    for target in validation_targets or []:
        if not isinstance(target, dict):
            continue

        host = str(target.get("host", "")).strip()

        if (
            not host
            or any(char in host for char in "/:@?#")
            or any(char.isspace() for char in host)
        ):
            continue

        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            continue

        if host not in hosts:
            hosts.append(host)

    return hosts or list(DEFAULT_SNI_HOSTS)


def normalize_endpoints(tcp_candidates):
    endpoints = set()

    for endpoint in tcp_candidates or []:
        try:
            if isinstance(endpoint, dict):
                ip = str(endpoint.get("ip", "")).strip()
                port = int(endpoint.get("port"))
            elif isinstance(endpoint, (tuple, list)) and len(endpoint) == 2:
                ip = str(endpoint[0]).strip()
                port = int(endpoint[1])
            else:
                ip, port_text = str(endpoint).rsplit(":", 1)
                ip = ip.strip()
                port = int(port_text)

            if (
                not ip
                or any(char.isspace() for char in ip)
                or not 1 <= port <= 65535
            ):
                continue

            endpoints.add((ip, port))

        except (ValueError, TypeError, AttributeError):
            continue

    return sorted(endpoints)


def get_certificate_details(ssl_object):
    certificate = {}
    certificate_binary = b""

    try:
        certificate = ssl_object.getpeercert() or {}
    except (ssl.SSLError, ValueError):
        pass

    try:
        certificate_binary = (
            ssl_object.getpeercert(binary_form=True) or b""
        )
    except (ssl.SSLError, ValueError):
        pass

    return {
        "certificate_size": len(certificate_binary),
        "certificate_subject": certificate.get("subject", []),
        "certificate_issuer": certificate.get("issuer", []),
        "certificate_not_before": certificate.get("notBefore"),
        "certificate_not_after": certificate.get("notAfter"),
        "certificate_verified": bool(certificate)
    }


async def probe_tls(
    ip,
    port,
    sni,
    timeout,
    verify_certificate=False
):
    writer = None

    try:
        context = build_tls_context(verify_certificate)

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

        cipher = ssl_object.cipher()
        certificate_details = get_certificate_details(ssl_object)

        return {
            "ip": ip,
            "port": port,
            "sni": sni,
            "tls_version": ssl_object.version(),
            "cipher": cipher[0] if cipher else None,
            "alpn": ssl_object.selected_alpn_protocol(),
            **certificate_details,
            "certificate_validation": (
                "verified"
                if verify_certificate
                else "not_verified"
            ),
            "http_response_checked": False,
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
    timeout=DEFAULT_TLS_TIMEOUT,
    max_concurrent=DEFAULT_TLS_CONCURRENCY,
    logger=None,
    verify_certificate=False
):
    if (
        not isinstance(max_concurrent, int)
        or isinstance(max_concurrent, bool)
        or max_concurrent < 1
    ):
        raise ValueError("max_concurrent must be a positive integer")

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number")

    if not isinstance(verify_certificate, bool):
        raise ValueError("verify_certificate must be a boolean")

    started = time.monotonic()

    sni_hosts = normalize_sni_hosts(validation_targets)
    endpoints = normalize_endpoints(tcp_candidates)

    queue = asyncio.Queue(maxsize=max_concurrent * 4)

    results = {}
    processed_checks = 0
    actual_checks = 0
    failed_checks = 0
    total = len(endpoints) * len(sni_hosts)

    async def producer():
        for endpoint in endpoints:
            await queue.put(endpoint)

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal processed_checks, actual_checks, failed_checks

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
                        verify_certificate=verify_certificate
                    )

                    processed_checks += 1

                    if result:
                        key = f"{ip}:{port}"
                        results[key] = result
                        break

                    failed_checks += 1

                    if logger and processed_checks % 250 == 0:
                        logger.info(
                            "TLS progress | Processed: %s/%s | Actual checks: %s | TLS endpoints: %s | Failed: %s",
                            processed_checks,
                            total,
                            actual_checks,
                            len(results),
                            failed_checks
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
        "failed_checks": failed_checks,
        "tcp_endpoints": len(endpoints),
        "sni_hosts": sni_hosts,
        "verify_certificate": verify_certificate,
        "diagnostic_only": True,
        "tls_failure_excludes_endpoint": False,
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "TLS completed | Planned: %s | Processed: %s | Actual checks: %s | TLS endpoints: %s | Failed: %s | Duration: %ss",
            total,
            processed_checks,
            actual_checks,
            len(results),
            failed_checks,
            elapsed
        )

    return output


def save_tls_results(result, output_dir):
    output_dir = Path(output_dir)
    tls_dir = output_dir / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)

    text_path = tls_dir / "tls_open.txt"
    json_path = tls_dir / "tls_details.json"

    temp_paths = []

    try:
        text_fd, text_temp_name = tempfile.mkstemp(
            prefix=".tls_open_",
            suffix=".tmp",
            dir=tls_dir
        )
        temp_paths.append(Path(text_temp_name))

        json_fd, json_temp_name = tempfile.mkstemp(
            prefix=".tls_details_",
            suffix=".tmp",
            dir=tls_dir
        )
        temp_paths.append(Path(json_temp_name))

        with os.fdopen(text_fd, "w", encoding="utf-8") as file:
            for item in result.get("results", []):
                file.write(
                    f'{item["ip"]}:{item["port"]}\n'
                )
            file.flush()
            os.fsync(file.fileno())

        with os.fdopen(json_fd, "w", encoding="utf-8") as file:
            json.dump(
                result,
                file,
                ensure_ascii=False,
                indent=2
            )
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        os.replace(temp_paths[0], text_path)
        os.replace(temp_paths[1], json_path)

    except BaseException:
        for temp_path in temp_paths:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return text_path, json_path
