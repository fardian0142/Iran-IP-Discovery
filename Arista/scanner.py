
import asyncio
import ipaddress
import json
import logging
import math
import time
from pathlib import Path

from sampler import sample_ips
from tcp_scan import run_tcp_scan, save_tcp_results
from tls_scan import run_tls_scan, save_tls_results
from protocol_check import run_protocol_check, save_protocol_results


PROTOCOLS = ("http", "https", "socks4", "socks5")

DEFAULT_TLS_CONCURRENCY = 150
DEFAULT_PROTOCOL_CONCURRENCY = 150
MIN_VALIDATION_TIMEOUT = 2.5


def clean_logs(output_dir):
    log_dir = Path(output_dir) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    for log_file in log_dir.glob("*.log"):
        if log_file.is_file():
            log_file.unlink()


def create_stage_logger(name, output_dir):
    log_dir = Path(output_dir) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(f"iran_ip_discovery.{name}")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    for handler in logger.handlers[:]:
        try:
            handler.flush()
        except Exception:
            pass

        try:
            handler.close()
        except Exception:
            pass

        logger.removeHandler(handler)

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    file_handler = logging.FileHandler(
        log_dir / f"{name}.log",
        mode="w",
        encoding="utf-8"
    )
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


def close_stage_loggers(loggers):
    for logger in loggers:
        for handler in logger.handlers[:]:
            try:
                handler.flush()
            except Exception:
                pass

            try:
                handler.close()
            except Exception:
                pass

            logger.removeHandler(handler)


def emit_external_log(logger, level, message, *args):
    if logger is None:
        return

    log_method = getattr(logger, level, None)

    if callable(log_method):
        try:
            log_method(message, *args)
        except Exception:
            pass


def save_json_atomic(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary = path.with_suffix(
        path.suffix + ".tmp"
    )

    try:
        with temporary.open("w", encoding="utf-8") as file:
            json.dump(
                data,
                file,
                ensure_ascii=False,
                indent=2,
                allow_nan=False
            )
            file.write("\n")

        temporary.replace(path)

    finally:
        if temporary.exists():
            temporary.unlink()


def get_result_count(result, key):
    if not isinstance(result, dict):
        return 0

    value = result.get(key, 0)

    if isinstance(value, bool) or not isinstance(value, int):
        return 0

    return max(0, value)


def get_result_value(result, key, default=0):
    if not isinstance(result, dict):
        return default

    return result.get(key, default)


def get_elapsed_value(result, key, fallback):
    value = get_result_value(
        result,
        key,
        fallback
    )

    if isinstance(value, bool):
        return fallback

    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError):
        return fallback

    if not math.isfinite(value) or value < 0:
        return fallback

    return round(value, 3)


def validate_stage_result(result, stage_name):
    if not isinstance(result, dict):
        raise RuntimeError(
            f"{stage_name} returned an invalid result"
        )

    return result


def validate_positive_number(value, name):
    if isinstance(value, bool):
        raise ValueError(
            f"{name} must be a positive finite number"
        )

    try:
        normalized = float(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(
            f"{name} must be a positive finite number"
        )

    if not math.isfinite(normalized) or normalized <= 0:
        raise ValueError(
            f"{name} must be a positive finite number"
        )

    return normalized


def validate_positive_integer(value, name):
    if isinstance(value, bool):
        raise ValueError(
            f"{name} must be a positive integer"
        )

    if not isinstance(value, int) or value <= 0:
        raise ValueError(
            f"{name} must be a positive integer"
        )

    return value


def get_config_concurrency(config, key, default):
    if config is None:
        return default

    if not isinstance(config, dict):
        raise ValueError(
            "config must be a dictionary"
        )

    value = config.get(key, default)

    return validate_positive_integer(
        value,
        key
    )


def candidate_key(candidate):
    try:
        return json.dumps(
            candidate,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str
        )
    except (TypeError, ValueError):
        return repr(candidate)


def normalize_candidate_collection(candidates):
    if not isinstance(candidates, (list, tuple, set)):
        return []

    normalized = []
    seen = set()

    for candidate in candidates:
        if candidate is None:
            continue

        key = candidate_key(candidate)

        if key in seen:
            continue

        seen.add(key)
        normalized.append(candidate)

    return normalized


def merge_tls_https_candidates(protocol_candidates, tls_result):
    if not isinstance(protocol_candidates, dict):
        protocol_candidates = {
            protocol: []
            for protocol in PROTOCOLS
        }

    https_candidates = protocol_candidates.setdefault(
        "https",
        []
    )

    if not isinstance(https_candidates, list):
        https_candidates = list(https_candidates)
        protocol_candidates["https"] = https_candidates

    seen = {
        candidate
        for candidate in https_candidates
        if isinstance(candidate, str)
    }

    added = 0
    tls_results = tls_result.get("results", [])

    if not isinstance(tls_results, list):
        return protocol_candidates, added

    for item in tls_results:
        if not isinstance(item, dict):
            continue

        ip = item.get("ip")
        port = item.get("port")

        if not isinstance(ip, str):
            continue

        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            continue

        try:
            normalized_ip = str(ipaddress.IPv4Address(ip))
        except ValueError:
            continue

        endpoint = f"{normalized_ip}:{port}"

        if endpoint in seen:
            continue

        https_candidates.append(endpoint)
        seen.add(endpoint)
        added += 1

    return protocol_candidates, added


def normalize_protocol_candidates(tcp_result):
    raw_protocol_candidates = tcp_result.get(
        "protocol_candidates"
    )

    if raw_protocol_candidates is None:
        return None

    if not isinstance(raw_protocol_candidates, dict):
        raise RuntimeError(
            "TCP scan returned an invalid protocol_candidates mapping"
        )

    normalized = {}

    for protocol in PROTOCOLS:
        raw_candidates = raw_protocol_candidates.get(protocol, [])

        if not isinstance(raw_candidates, (list, tuple, set)):
            raise RuntimeError(
                f"TCP scan returned an invalid candidate collection for {protocol}"
            )

        normalized[protocol] = normalize_candidate_collection(
            raw_candidates
        )

    return normalized


def normalize_candidates(tcp_result):
    candidates = tcp_result.get("candidates")

    if candidates is not None:
        if not isinstance(candidates, (list, tuple, set)):
            raise RuntimeError(
                "TCP scan did not return a valid candidates collection"
            )

        normalized = normalize_candidate_collection(
            candidates
        )
    else:
        normalized = []

    protocol_candidates = normalize_protocol_candidates(
        tcp_result
    )

    if protocol_candidates is not None:
        seen = {
            candidate_key(candidate)
            for candidate in normalized
        }

        for protocol in PROTOCOLS:
            for candidate in protocol_candidates[protocol]:
                key = candidate_key(candidate)

                if key in seen:
                    continue

                seen.add(key)
                normalized.append(candidate)

    return normalized


def build_protocol_input(tcp_candidates, protocol_candidates):
    return {
        "candidates": list(tcp_candidates),
        "protocol_candidates": protocol_candidates
    }


def create_empty_tls_result():
    return {
        "total_checks": 0,
        "planned_checks": 0,
        "actual_checks": 0,
        "tls_open": 0,
        "sni_hosts": {},
        "results": []
    }


def create_empty_protocol_result():
    return {
        "total_endpoints": 0,
        "total_targets": 0,
        "total_jobs": 0,
        "total_checks": 0,
        "actual_checks": 0,
        "skipped_cached": 0,
        "protocols": {
            protocol: 0
            for protocol in PROTOCOLS
        },
        "results": []
    }


def normalize_validation_targets(validation_targets):
    if not isinstance(validation_targets, (list, tuple)):
        raise ValueError(
            "validation_targets must be a list or tuple"
        )

    if not validation_targets:
        raise ValueError(
            "validation_targets cannot be empty"
        )

    normalized = []

    for index, target in enumerate(validation_targets):
        if not isinstance(target, dict):
            raise ValueError(
                "Each validation target must be a dictionary"
            )

        host = target.get("host")
        port = target.get("port")
        http_port = target.get("http_port")
        path = target.get("path", "/")
        priority = target.get("priority", index)

        if not isinstance(host, str) or not host.strip():
            raise ValueError(
                "Validation target host must be a non-empty string"
            )

        host = host.strip()

        if any(character.isspace() for character in host):
            raise ValueError(
                "Validation target host cannot contain whitespace"
            )

        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(
                "Validation target port must be an integer"
            )

        if not 1 <= port <= 65535:
            raise ValueError(
                "Validation target port is outside the valid range"
            )

        if isinstance(http_port, bool) or not isinstance(http_port, int):
            raise ValueError(
                "Validation target http_port must be an integer"
            )

        if not 1 <= http_port <= 65535:
            raise ValueError(
                "Validation target http_port is outside the valid range"
            )

        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError(
                "Validation target path must start with '/'"
            )

        if isinstance(priority, bool):
            raise ValueError(
                "Validation target priority must be a finite number"
            )

        try:
            priority = float(priority)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(
                "Validation target priority must be a finite number"
            )

        if not math.isfinite(priority):
            raise ValueError(
                "Validation target priority must be a finite number"
            )

        normalized.append({
            **target,
            "host": host,
            "port": port,
            "http_port": http_port,
            "path": path,
            "priority": priority,
            "_original_order": index
        })

    normalized.sort(
        key=lambda item: (
            item["priority"],
            item["_original_order"]
        )
    )

    for target in normalized:
        target.pop("_original_order", None)

    return normalized


def build_pipeline_summary(
    ips,
    tcp_result,
    tls_result,
    protocol_result,
    tcp_candidates,
    sampling_elapsed,
    tcp_elapsed,
    tls_elapsed,
    protocol_elapsed,
    total_elapsed
):
    tcp_checks = (
        get_result_count(tcp_result, "actual_checks")
        or get_result_count(tcp_result, "total_checks")
    )

    tls_checks = (
        get_result_count(tls_result, "actual_checks")
        or get_result_count(tls_result, "total_checks")
    )

    protocol_checks = (
        get_result_count(protocol_result, "actual_checks")
        or get_result_count(protocol_result, "total_checks")
    )

    tcp_open = get_result_count(
        tcp_result,
        "open_endpoints"
    )

    tls_open = get_result_count(
        tls_result,
        "tls_open"
    )

    raw_protocol_counts = protocol_result.get(
        "protocols",
        {}
    )

    if not isinstance(raw_protocol_counts, dict):
        raw_protocol_counts = {}

    protocol_counts = {
        protocol: get_result_count(
            raw_protocol_counts,
            protocol
        )
        for protocol in PROTOCOLS
    }

    sni_hosts = get_result_value(
        tls_result,
        "sni_hosts",
        {}
    )

    if not isinstance(sni_hosts, dict):
        sni_hosts = {}

    raw_protocol_candidates = tcp_result.get(
        "protocol_candidates"
    )

    protocol_candidate_counts = {}

    if isinstance(raw_protocol_candidates, dict):
        for protocol in PROTOCOLS:
            candidates = raw_protocol_candidates.get(
                protocol,
                []
            )

            protocol_candidate_counts[protocol] = (
                len(candidates)
                if isinstance(candidates, (list, tuple, set))
                else 0
            )

    return {
        "sampled_ips": len(ips),
        "tcp": {
            "total_checks": get_result_count(
                tcp_result,
                "total_checks"
            ),
            "actual_checks": tcp_checks,
            "open_endpoints": tcp_open,
            "candidate_endpoints": len(tcp_candidates),
            "protocol_candidates": protocol_candidate_counts,
            "elapsed_seconds": get_elapsed_value(
                tcp_result,
                "elapsed_seconds",
                tcp_elapsed
            )
        },
        "tls": {
            "total_checks": get_result_count(
                tls_result,
                "total_checks"
            ),
            "planned_checks": (
                get_result_count(
                    tls_result,
                    "planned_checks"
                )
                or get_result_count(
                    tls_result,
                    "total_checks"
                )
            ),
            "actual_checks": tls_checks,
            "tls_open": tls_open,
            "sni_hosts": sni_hosts,
            "elapsed_seconds": get_elapsed_value(
                tls_result,
                "elapsed_seconds",
                tls_elapsed
            )
        },
        "protocol_check": {
            "total_endpoints": get_result_count(
                protocol_result,
                "total_endpoints"
            ),
            "total_targets": get_result_count(
                protocol_result,
                "total_targets"
            ),
            "total_jobs": get_result_count(
                protocol_result,
                "total_jobs"
            ),
            "total_checks": get_result_count(
                protocol_result,
                "total_checks"
            ),
            "actual_checks": protocol_checks,
            "skipped_cached": get_result_count(
                protocol_result,
                "skipped_cached"
            ),
            "protocols": protocol_counts,
            "elapsed_seconds": get_elapsed_value(
                protocol_result,
                "elapsed_seconds",
                protocol_elapsed
            )
        },
        "stage_durations": {
            "sampling": sampling_elapsed,
            "tcp_scan": tcp_elapsed,
            "tls_scan": tls_elapsed,
            "protocol_check": protocol_elapsed
        },
        "sampling_elapsed_seconds": sampling_elapsed,
        "total_elapsed_seconds": total_elapsed
    }


async def run_pipeline(
    normalized_cidrs_file,
    output_dir,
    max_ips,
    timeout,
    max_concurrent,
    batch_size,
    validation_targets,
    config=None,
    logger=None
):
    started = time.monotonic()

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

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

    if isinstance(max_ips, bool) or not isinstance(max_ips, int) or max_ips <= 0:
        raise ValueError(
            "max_ips must be a positive integer"
        )

    validation_targets = normalize_validation_targets(
        validation_targets
    )

    tls_max_concurrent = get_config_concurrency(
        config,
        "proxy_scan_tls_max_concurrent",
        min(max_concurrent, DEFAULT_TLS_CONCURRENCY)
    )

    protocol_max_concurrent = get_config_concurrency(
        config,
        "proxy_scan_protocol_max_concurrent",
        DEFAULT_PROTOCOL_CONCURRENCY
    )

    validation_timeout = max(
        timeout,
        MIN_VALIDATION_TIMEOUT
    )

    stage_loggers = []
    pipeline_logger = None

    try:
        clean_logs(output_dir)

        sampler_logger = create_stage_logger(
            "sampler",
            output_dir
        )
        stage_loggers.append(sampler_logger)

        tcp_logger = create_stage_logger(
            "tcp_scan",
            output_dir
        )
        stage_loggers.append(tcp_logger)

        tls_logger = create_stage_logger(
            "tls_scan",
            output_dir
        )
        stage_loggers.append(tls_logger)

        protocol_logger = create_stage_logger(
            "protocol_check",
            output_dir
        )
        stage_loggers.append(protocol_logger)

        pipeline_logger = create_stage_logger(
            "pipeline",
            output_dir
        )
        stage_loggers.append(pipeline_logger)

        pipeline_logger.info(
            "Pipeline started"
        )
        emit_external_log(
            logger,
            "info",
            "Pipeline started"
        )

        sampler_logger.info(
            "Stage 1 started: IP sampling"
        )

        sampling_started = time.monotonic()

        ips = sample_ips(
            normalized_cidrs_file,
            max_ips=max_ips,
            logger=sampler_logger
        )

        sampling_elapsed = round(
            time.monotonic() - sampling_started,
            3
        )

        if not isinstance(ips, (list, tuple, set)) or not ips:
            raise RuntimeError(
                "IP sampling returned no valid addresses"
            )

        ips = list(ips)

        sampler_logger.info(
            "Stage 1 completed | Selected IPs: %s | Duration: %ss",
            len(ips),
            sampling_elapsed
        )

        tcp_logger.info(
            "Stage 2 started: TCP discovery"
        )

        tcp_started = time.monotonic()

        tcp_result = await run_tcp_scan(
            ips=ips,
            timeout=timeout,
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            logger=tcp_logger,
            config=config
        )

        tcp_result = validate_stage_result(
            tcp_result,
            "TCP scan"
        )

        tcp_candidates = normalize_candidates(
            tcp_result
        )

        protocol_candidates = normalize_protocol_candidates(
            tcp_result
        )

        save_tcp_results(
            tcp_result,
            output_dir
        )

        tcp_elapsed = round(
            time.monotonic() - tcp_started,
            3
        )

        tcp_open = get_result_count(
            tcp_result,
            "open_endpoints"
        )

        tcp_checks = (
            get_result_count(tcp_result, "actual_checks")
            or get_result_count(tcp_result, "total_checks")
        )

        tcp_logger.info(
            "Stage 2 completed | Checks: %s | Open endpoints: %s | Candidates: %s | Duration: %ss",
            tcp_checks,
            tcp_open,
            len(tcp_candidates),
            tcp_elapsed
        )

        if protocol_candidates is not None:
            protocol_logger.info(
                "Protocol-specific TCP candidates | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s",
                len(protocol_candidates["http"]),
                len(protocol_candidates["https"]),
                len(protocol_candidates["socks4"]),
                len(protocol_candidates["socks5"])
            )

        if tcp_candidates:
            tls_logger.info(
                "Stage 3 started: TLS discovery"
            )

            tls_started = time.monotonic()

            tls_result = await run_tls_scan(
                tcp_candidates=tcp_candidates,
                validation_targets=validation_targets,
                timeout=validation_timeout,
                max_concurrent=tls_max_concurrent,
                logger=tls_logger
            )

            tls_result = validate_stage_result(
                tls_result,
                "TLS scan"
            )

            protocol_candidates, tls_https_candidates_added = (
                merge_tls_https_candidates(
                    protocol_candidates,
                    tls_result
                )
            )
            tcp_result["protocol_candidates"] = protocol_candidates

            tls_logger.info(
                "TLS-derived HTTPS candidates added: %s",
                tls_https_candidates_added
            )

            tls_elapsed = round(
                time.monotonic() - tls_started,
                3
            )

        else:
            tls_logger.warning(
                "Stage 3 skipped | No TCP candidate endpoints"
            )

            tls_result = create_empty_tls_result()
            tls_elapsed = 0.0

        save_tls_results(
            tls_result,
            output_dir
        )

        tls_checks = (
            get_result_count(tls_result, "actual_checks")
            or get_result_count(tls_result, "total_checks")
        )

        tls_open = get_result_count(
            tls_result,
            "tls_open"
        )

        tls_logger.info(
            "Stage 3 completed | Checks: %s | TLS endpoints: %s | Concurrency: %s | Duration: %ss",
            tls_checks,
            tls_open,
            tls_max_concurrent,
            tls_elapsed
        )

        protocol_logger.info(
            "Stage 4 started: Proxy protocol validation"
        )

        if tcp_candidates:
            protocol_input = build_protocol_input(
                tcp_candidates,
                protocol_candidates
            )

            expected_jobs = (
                sum(
                    len(protocol_candidates[protocol])
                    for protocol in PROTOCOLS
                )
                if protocol_candidates is not None
                else len(tcp_candidates) * len(PROTOCOLS)
            )

            protocol_logger.info(
                "Protocol validation input | TCP candidates: %s | Expected jobs: %s | Concurrency: %s",
                len(tcp_candidates),
                expected_jobs,
                protocol_max_concurrent
            )

            protocol_started = time.monotonic()

            protocol_result = await run_protocol_check(
                tcp_candidates=protocol_input,
                validation_targets=validation_targets,
                timeout=validation_timeout,
                max_concurrent=protocol_max_concurrent,
                logger=protocol_logger,
                config=config
            )

            protocol_result = validate_stage_result(
                protocol_result,
                "Protocol validation"
            )

            protocol_elapsed = round(
                time.monotonic() - protocol_started,
                3
            )

        else:
            protocol_logger.warning(
                "Stage 4 skipped | No TCP candidate endpoints"
            )

            protocol_result = create_empty_protocol_result()
            protocol_elapsed = 0.0

        save_protocol_results(
            protocol_result,
            output_dir
        )

        raw_protocol_counts = protocol_result.get(
            "protocols",
            {}
        )

        if not isinstance(raw_protocol_counts, dict):
            raw_protocol_counts = {}

        protocol_counts = {
            protocol: get_result_count(
                raw_protocol_counts,
                protocol
            )
            for protocol in PROTOCOLS
        }

        protocol_checks = (
            get_result_count(protocol_result, "actual_checks")
            or get_result_count(protocol_result, "total_checks")
        )

        protocol_logger.info(
            "Stage 4 completed | Endpoints: %s | Jobs: %s | Checks: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Concurrency: %s | Duration: %ss",
            get_result_count(protocol_result, "total_endpoints"),
            get_result_count(protocol_result, "total_jobs"),
            protocol_checks,
            protocol_counts["http"],
            protocol_counts["https"],
            protocol_counts["socks4"],
            protocol_counts["socks5"],
            protocol_max_concurrent,
            protocol_elapsed
        )

        elapsed = round(
            time.monotonic() - started,
            3
        )

        summary = build_pipeline_summary(
            ips=ips,
            tcp_result=tcp_result,
            tls_result=tls_result,
            protocol_result=protocol_result,
            tcp_candidates=tcp_candidates,
            sampling_elapsed=sampling_elapsed,
            tcp_elapsed=tcp_elapsed,
            tls_elapsed=tls_elapsed,
            protocol_elapsed=protocol_elapsed,
            total_elapsed=elapsed
        )

        summary_path = (
            output_dir / "proxy_scan_summary.json"
        )

        save_json_atomic(
            summary_path,
            summary
        )

        pipeline_logger.info(
            "Pipeline completed | Sampled: %s | TCP open: %s | TLS open: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Duration: %ss",
            len(ips),
            tcp_open,
            tls_open,
            protocol_counts["http"],
            protocol_counts["https"],
            protocol_counts["socks4"],
            protocol_counts["socks5"],
            elapsed
        )

        emit_external_log(
            logger,
            "info",
            "Pipeline completed | Sampled: %s | TCP open: %s | TLS open: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Duration: %ss",
            len(ips),
            tcp_open,
            tls_open,
            protocol_counts["http"],
            protocol_counts["https"],
            protocol_counts["socks4"],
            protocol_counts["socks5"],
            elapsed
        )

        return summary

    except asyncio.CancelledError:
        if pipeline_logger:
            pipeline_logger.warning(
                "Pipeline cancelled"
            )

        emit_external_log(
            logger,
            "warning",
            "Pipeline cancelled"
        )
        raise

    except Exception:
        active_logger = pipeline_logger or logging.getLogger(
            "iran_ip_discovery.pipeline"
        )

        active_logger.exception(
            "Pipeline failed"
        )

        emit_external_log(
            logger,
            "exception",
            "Pipeline failed"
        )
        raise

    finally:
        close_stage_loggers(stage_loggers)


def run_proxy_scan(
    normalized_cidrs_file,
    output_dir,
    max_ips=10000,
    timeout=1.5,
    max_concurrent=400,
    batch_size=500,
    max_file_size_mb=5,
    validation_targets=None,
    logger=None,
    config=None
):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(
            run_pipeline(
                normalized_cidrs_file=normalized_cidrs_file,
                output_dir=output_dir,
                max_ips=max_ips,
                timeout=timeout,
                max_concurrent=max_concurrent,
                batch_size=batch_size,
                validation_targets=validation_targets,
                config=config,
                logger=logger
            )
        )

    raise RuntimeError(
        "run_proxy_scan cannot be called from an active event loop; use run_pipeline instead"
    )
