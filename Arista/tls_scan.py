
import asyncio
import json
import ssl
import time
from pathlib import Path


def build_tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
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

    if not hosts:
        hosts = [
            "www.cloudflare.com",
            "www.google.com"
        ]

    return hosts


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

        certificate = ssl_object.getpeercert()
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
        except Exception:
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
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive number")

    started = time.monotonic()

    sni_hosts = normalize_sni_hosts(validation_targets)

    endpoints = set()

    for endpoint in tcp_candidates:
        try:
            ip, port_text = endpoint.rsplit(":", 1)
            port = int(port_text)

            if not 1 <= port <= 65535:
                continue

            endpoints.add((ip, port))

        except (ValueError, AttributeError):
            continue

    endpoints = sorted(endpoints)

    queue = asyncio.Queue(maxsize=max_concurrent * 4)

    results = {}
    processed_checks = 0
    actual_checks = 0
    skipped_cached = 0
    total = len(endpoints) * len(sni_hosts)

    async def producer():
        for ip, port in endpoints:
            await queue.put((ip, port))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal processed_checks, actual_checks, skipped_cached

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port = job

                for sni in sni_hosts:
                    if cache and cache.is_blocked(
                        scope="tls",
                        ip=ip,
                        port=port,
                        discriminator=sni
                    ):
                        skipped_cached += 1
                        processed_checks += 1
                        continue

                    actual_checks += 1

                    result = await probe_tls(
                        ip,
                        port,
                        sni,
                        timeout
                    )

                    processed_checks += 1

                    if result:
                        key = f"{ip}:{port}"
                        results[key] = result
                        break

                    if cache:
                        cache.mark_failed(
                            scope="tls",
                            ip=ip,
                            port=port,
                            discriminator=sni,
                            reason="tls_handshake_failed"
                        )

                    if logger and processed_checks % 250 == 0:
                        logger.info(
                            "TLS progress | Processed: %s/%s | Actual checks: %s | Cached skips: %s | TLS endpoints: %s",
                            processed_checks,
                            total,
                            actual_checks,
                            skipped_cached,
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

    output = {
        "results": list(results.values()),
        "total_checks": actual_checks,
        "processed_checks": processed_checks,
        "actual_checks": actual_checks,
        "skipped_cached": skipped_cached,
        "planned_checks": total,
        "tls_open": len(results),
        "sni_hosts": sni_hosts,
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "TLS completed | Planned: %s | Processed: %s | Actual checks: %s | Cached skips: %s | TLS endpoints: %s | Duration: %ss",
            total,
            processed_checks,
            actual_checks,
            skipped_cached,
            len(results),
            elapsed
        )

    return output


def save_tls_results(result, output_dir):
    output_dir = Path(output_dir)
    tls_dir = output_dir / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)

    text_path = tls_dir / "tls_open.txt"
    json_path = tls_dir / "tls_details.json"

    text_temp = text_path.with_suffix(".tmp")
    json_temp = json_path.with_suffix(".tmp")

    with open(text_temp, "w", encoding="utf-8") as file:
        for item in result["results"]:
            file.write(
                f'{item["ip"]}:{item["port"]}\n'
            )

    with open(json_temp, "w", encoding="utf-8") as file:
        json.dump(
            result,
            file,
            ensure_ascii=False,
            indent=2
        )
        file.write("\n")

    text_temp.replace(text_path)
    json_temp.replace(json_path)

    return text_path, json_path
