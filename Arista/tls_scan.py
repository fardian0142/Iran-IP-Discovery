
import asyncio
import json
import socket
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

        if not host or any(char in host for char in "/:@?#"):
            continue

        try:
            host = host.encode("idna").decode("ascii")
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

        reader, writer = await asyncio.wait_for(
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
            certificate_binary = ssl_object.getpeercert(binary_form=True)
            certificate_size = len(certificate_binary) if certificate_binary else 0
        except Exception:
            certificate_size = 0

        result = {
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

        return result

    except asyncio.CancelledError:
        raise

    except (
        ssl.SSLError,
        asyncio.TimeoutError,
        OSError,
        ConnectionError,
        ValueError,
        RuntimeError
    ):
        return None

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
    started = time.monotonic()

    sni_hosts = normalize_sni_hosts(validation_targets)

    queue = asyncio.Queue(maxsize=max_concurrent * 4)

    results = {}
    completed = 0
    total = len(tcp_candidates) * len(sni_hosts)

    async def producer():
        for endpoint in tcp_candidates:
            try:
                ip, port_text = endpoint.rsplit(":", 1)
                port = int(port_text)
            except (ValueError, AttributeError):
                continue

            for sni in sni_hosts:
                await queue.put((ip, port, sni))

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port, sni = job

                result = await probe_tls(
                    ip,
                    port,
                    sni,
                    timeout
                )

                if result:
                    key = f"{ip}:{port}"
                    existing = results.get(key)

                    if existing is None:
                        results[key] = result

                completed += 1

                if logger and completed % 250 == 0:
                    logger.info(
                        "TLS progress | Completed: %s/%s | TLS endpoints: %s",
                        completed,
                        total,
                        len(results)
                    )

            finally:
                queue.task_done()

    workers = [
        asyncio.create_task(worker())
        for _ in range(max_concurrent)
    ]

    await producer()
    await queue.join()
    await asyncio.gather(*workers)

    elapsed = round(time.monotonic() - started, 3)

    output = {
        "results": list(results.values()),
        "total_checks": completed,
        "tls_open": len(results),
        "sni_hosts": sni_hosts,
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "TLS completed | Checks: %s | TLS endpoints: %s | Duration: %ss",
            completed,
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
