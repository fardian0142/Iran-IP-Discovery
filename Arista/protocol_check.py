
import asyncio
import json
import logging
import ssl
import time
from pathlib import Path


PROTOCOLS = ("http", "https", "socks4", "socks5")
USER_AGENT = "Arista-IP-Discovery/1.0"
MAX_RESPONSE_HEADER = 16384


def build_tls_context(verify=True):
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        context.set_alpn_protocols(["http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass

    return context


def normalize_targets(validation_targets):
    targets = []
    seen = set()

    for item in validation_targets or []:
        if not isinstance(item, dict):
            continue

        host = str(item.get("host", "")).strip()
        path = str(item.get("path", "/")).strip()

        try:
            port = int(item.get("port", 443))
        except (ValueError, TypeError):
            continue

        if (
            not host
            or any(char in host for char in "/:@?#")
            or any(char.isspace() for char in host)
        ):
            continue

        if not 1 <= port <= 65535:
            continue

        if not path.startswith("/"):
            path = "/" + path

        if any(char in path for char in "\r\n"):
            continue

        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            continue

        key = (host.lower(), port, path)

        if key in seen:
            continue

        seen.add(key)

        targets.append({
            "host": host,
            "port": port,
            "path": path
        })

    if not targets:
        raise ValueError("No valid validation targets configured")

    return targets


def parse_endpoint(endpoint):
    if not isinstance(endpoint, str):
        return None

    try:
        ip, port_text = endpoint.rsplit(":", 1)
        port = int(port_text)

        if not ip or not 1 <= port <= 65535:
            return None

        return ip, port

    except (ValueError, AttributeError):
        return None


async def open_connection(ip, port, timeout, use_tls=False):
    options = {
        "limit": MAX_RESPONSE_HEADER
    }

    if use_tls:
        context = build_tls_context(verify=False)

        return await asyncio.wait_for(
            asyncio.open_connection(
                ip,
                port,
                ssl=context,
                server_hostname=None,
                ssl_handshake_timeout=timeout,
                **options
            ),
            timeout=timeout + 0.5
        )

    return await asyncio.wait_for(
        asyncio.open_connection(
            ip,
            port,
            **options
        ),
        timeout=timeout
    )


async def close_connection(writer):
    if writer is None:
        return

    try:
        writer.close()

        await asyncio.wait_for(
            writer.wait_closed(),
            timeout=0.5
        )

    except Exception:
        try:
            writer.transport.abort()
        except Exception:
            pass


async def read_http_response(reader, timeout):
    try:
        response = await asyncio.wait_for(
            reader.readuntil(b"\r\n\r\n"),
            timeout=timeout
        )

    except (
        asyncio.LimitOverrunError,
        asyncio.IncompleteReadError
    ):
        return None

    if len(response) > MAX_RESPONSE_HEADER:
        return None

    first_line = response.split(b"\r\n", 1)[0]

    try:
        parts = first_line.decode("latin-1").split()

        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            return None

        status_code = int(parts[1])

        if not 100 <= status_code <= 599:
            return None

        return status_code

    except (ValueError, UnicodeError):
        return None


async def establish_tls_tunnel(writer, target, timeout):
    context = build_tls_context(verify=True)

    await asyncio.wait_for(
        writer.start_tls(
            context,
            server_hostname=target["host"],
            ssl_handshake_timeout=timeout
        ),
        timeout=timeout + 0.5
    )


async def validate_https_response(reader, writer, target, timeout):
    request = (
        f"GET {target['path']} HTTP/1.1\r\n"
        f"Host: {target['host']}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")

    writer.write(request)

    await asyncio.wait_for(
        writer.drain(),
        timeout=timeout
    )

    status_code = await read_http_response(
        reader,
        timeout
    )

    if status_code is None or not 200 <= status_code < 400:
        return None

    return status_code


async def probe_http(ip, port, target, timeout, use_tls=False):
    reader = None
    writer = None

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout,
            use_tls=use_tls
        )

        destination = f"{target['host']}:{target['port']}"

        request = (
            f"CONNECT {destination} HTTP/1.1\r\n"
            f"Host: {destination}\r\n"
            "Proxy-Connection: Keep-Alive\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "\r\n"
        ).encode("ascii")

        writer.write(request)

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        connect_status = await read_http_response(
            reader,
            timeout
        )

        if connect_status != 200:
            return None

        await establish_tls_tunnel(
            writer,
            target,
            timeout
        )

        response_status = await validate_https_response(
            reader,
            writer,
            target,
            timeout
        )

        if response_status is None:
            return None

        return {
            "ip": ip,
            "port": port,
            "protocol": "https" if use_tls else "http",
            "status": "valid",
            "connect_status": connect_status,
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except Exception:
        return None

    finally:
        await close_connection(writer)


async def probe_socks4(ip, port, target, timeout):
    reader = None
    writer = None

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout
        )

        domain = target["host"].encode("ascii")

        if not 1 <= len(domain) <= 255:
            return None

        request = (
            b"\x04\x01"
            + target["port"].to_bytes(2, "big")
            + b"\x00\x00\x00\x01"
            + b"\x00"
            + domain
            + b"\x00"
        )

        writer.write(request)

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        response = await asyncio.wait_for(
            reader.readexactly(8),
            timeout=timeout
        )

        if response[0] != 0 or response[1] != 90:
            return None

        await establish_tls_tunnel(
            writer,
            target,
            timeout
        )

        response_status = await validate_https_response(
            reader,
            writer,
            target,
            timeout
        )

        if response_status is None:
            return None

        return {
            "ip": ip,
            "port": port,
            "protocol": "socks4",
            "status": "valid",
            "reply_code": response[1],
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except Exception:
        return None

    finally:
        await close_connection(writer)


async def read_socks5_reply(reader, timeout):
    header = await asyncio.wait_for(
        reader.readexactly(4),
        timeout=timeout
    )

    version, reply, reserved, address_type = header

    if version != 5 or reserved != 0:
        return None

    if address_type == 1:
        await asyncio.wait_for(
            reader.readexactly(4),
            timeout=timeout
        )

    elif address_type == 3:
        length = await asyncio.wait_for(
            reader.readexactly(1),
            timeout=timeout
        )

        await asyncio.wait_for(
            reader.readexactly(length[0]),
            timeout=timeout
        )

    elif address_type == 4:
        await asyncio.wait_for(
            reader.readexactly(16),
            timeout=timeout
        )

    else:
        return None

    await asyncio.wait_for(
        reader.readexactly(2),
        timeout=timeout
    )

    return reply


async def probe_socks5(ip, port, target, timeout):
    reader = None
    writer = None

    try:
        reader, writer = await open_connection(
            ip,
            port,
            timeout
        )

        writer.write(b"\x05\x01\x00")

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        greeting = await asyncio.wait_for(
            reader.readexactly(2),
            timeout=timeout
        )

        if greeting != b"\x05\x00":
            return None

        domain = target["host"].encode("ascii")

        if not 1 <= len(domain) <= 255:
            return None

        request = (
            b"\x05\x01\x00\x03"
            + bytes([len(domain)])
            + domain
            + target["port"].to_bytes(2, "big")
        )

        writer.write(request)

        await asyncio.wait_for(
            writer.drain(),
            timeout=timeout
        )

        reply = await read_socks5_reply(
            reader,
            timeout
        )

        if reply != 0:
            return None

        await establish_tls_tunnel(
            writer,
            target,
            timeout
        )

        response_status = await validate_https_response(
            reader,
            writer,
            target,
            timeout
        )

        if response_status is None:
            return None

        return {
            "ip": ip,
            "port": port,
            "protocol": "socks5",
            "status": "valid",
            "reply_code": reply,
            "response_status": response_status,
            "target": target
        }

    except asyncio.CancelledError:
        raise

    except Exception:
        return None

    finally:
        await close_connection(writer)


async def probe_protocol(ip, port, protocol, target, timeout):
    if protocol == "http":
        return await probe_http(
            ip,
            port,
            target,
            timeout
        )

    if protocol == "https":
        return await probe_http(
            ip,
            port,
            target,
            timeout,
            use_tls=True
        )

    if protocol == "socks4":
        return await probe_socks4(
            ip,
            port,
            target,
            timeout
        )

    if protocol == "socks5":
        return await probe_socks5(
            ip,
            port,
            target,
            timeout
        )

    return None


async def run_protocol_check(
    tcp_candidates,
    validation_targets,
    timeout=2.5,
    max_concurrent=150,
    logger=None
):
    started = time.monotonic()

    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if max_concurrent < 1:
        raise ValueError("max_concurrent must be greater than zero")

    targets = normalize_targets(validation_targets)

    endpoints = []
    seen = set()

    for endpoint in tcp_candidates:
        parsed = parse_endpoint(endpoint)

        if parsed is None:
            continue

        normalized = f"{parsed[0]}:{parsed[1]}"

        if normalized in seen:
            continue

        seen.add(normalized)
        endpoints.append(parsed)

    total_jobs = len(endpoints) * len(PROTOCOLS)

    queue = asyncio.Queue(
        maxsize=max_concurrent * 4
    )

    results = {
        protocol: []
        for protocol in PROTOCOLS
    }

    completed_jobs = 0
    total_checks = 0

    async def producer():
        for ip, port in endpoints:
            for protocol in PROTOCOLS:
                await queue.put(
                    (ip, port, protocol)
                )

        for _ in range(max_concurrent):
            await queue.put(None)

    async def worker():
        nonlocal completed_jobs
        nonlocal total_checks

        while True:
            job = await queue.get()

            try:
                if job is None:
                    return

                ip, port, protocol = job

                for target in targets:
                    total_checks += 1

                    result = await probe_protocol(
                        ip,
                        port,
                        protocol,
                        target,
                        timeout
                    )

                    if result is not None:
                        results[protocol].append(result)
                        break

                    if logger and total_checks % 250 == 0:
                        counts = {
                            name: len(items)
                            for name, items in results.items()
                        }

                        logger.info(
                            "Protocol progress | Jobs: %s/%s | Checks: %s | Valid: %s",
                            completed_jobs,
                            total_jobs,
                            total_checks,
                            counts
                        )

                completed_jobs += 1

                if logger and completed_jobs % 100 == 0:
                    counts = {
                        name: len(items)
                        for name, items in results.items()
                    }

                    logger.info(
                        "Protocol progress | Jobs: %s/%s | Checks: %s | Valid: %s",
                        completed_jobs,
                        total_jobs,
                        total_checks,
                        counts
                    )

            finally:
                queue.task_done()

    workers = [
        asyncio.create_task(worker())
        for _ in range(max_concurrent)
    ]

    try:
        await producer()
        await queue.join()
        await asyncio.gather(*workers)

    except BaseException:
        for task in workers:
            task.cancel()

        await asyncio.gather(
            *workers,
            return_exceptions=True
        )

        raise

    elapsed = round(
        time.monotonic() - started,
        3
    )

    output = {
        "total_endpoints": len(endpoints),
        "total_targets": len(targets),
        "total_jobs": total_jobs,
        "total_checks": total_checks,
        "protocols": {
            name: len(items)
            for name, items in results.items()
        },
        "results": results,
        "validation_targets": targets,
        "elapsed_seconds": elapsed
    }

    if logger:
        logger.info(
            "Protocol check completed | Endpoints: %s | Jobs: %s | Checks: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Duration: %ss",
            len(endpoints),
            total_jobs,
            total_checks,
            len(results["http"]),
            len(results["https"]),
            len(results["socks4"]),
            len(results["socks5"]),
            elapsed
        )

    return output


def save_protocol_results(result, output_dir):
    output_dir = Path(output_dir)
    protocols_dir = output_dir / "protocols"
    protocols_dir.mkdir(parents=True, exist_ok=True)

    files = {
        "http": "http_candidates.txt",
        "https": "https_candidates.txt",
        "socks4": "socks4_candidates.txt",
        "socks5": "socks5_candidates.txt"
    }

    saved_paths = {}

    for protocol, filename in files.items():
        path = protocols_dir / filename
        temp_path = path.with_suffix(".tmp")

        with open(temp_path, "w", encoding="utf-8") as file:
            for item in result["results"][protocol]:
                file.write(
                    f'{item["ip"]}:{item["port"]}\n'
                )

        temp_path.replace(path)
        saved_paths[protocol] = path

    json_path = protocols_dir / "protocol_details.json"
    json_temp = json_path.with_suffix(".tmp")

    with open(json_temp, "w", encoding="utf-8") as file:
        json.dump(
            result,
            file,
            ensure_ascii=False,
            indent=2
        )
        file.write("\n")

    json_temp.replace(json_path)
    saved_paths["details"] = json_path

    return saved_paths
