
import asyncio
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


def normalize_candidates(tcp_result):
    candidates = tcp_result.get("candidates")

    if not isinstance(candidates, (list, tuple, set)):
        raise RuntimeError(
            "TCP scan did not return a valid candidates collection"
        )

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

    if not normalized:
        raise RuntimeError(
            "TCP scan returned no valid candidate endpoints"
        )

    return normalized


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

    for target in validation_targets:
        if not isinstance(target, dict):
            raise ValueError(
                "Each validation target must be a dictionary"
            )

        host = target.get("host")
        port = target.get("port")
        http_port = target.get("http_port")
        path = target.get("path", "/")

        if not isinstance(host, str) or not host.strip():
            raise ValueError(
                "Validation target host must be a non-empty string"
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

        normalized.append({
            **target,
            "host": host.strip(),
            "port": port,
            "http_port": http_port,
            "path": path
        })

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
    config=None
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

        save_tls_results(
            tls_result,
            output_dir
        )

        tls_elapsed = round(
            time.monotonic() - tls_started,
            3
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

        protocol_logger.info(
            "Protocol validation input | TCP candidates: %s | Protocols per endpoint: %s | Expected jobs: %s | Concurrency: %s",
            len(tcp_candidates),
            len(PROTOCOLS),
            len(tcp_candidates) * len(PROTOCOLS),
            protocol_max_concurrent
        )

        protocol_started = time.monotonic()

        protocol_result = await run_protocol_check(
            tcp_candidates=tcp_candidates,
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

        save_protocol_results(
            protocol_result,
            output_dir
        )

        protocol_elapsed = round(
            time.monotonic() - protocol_started,
            3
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

        return summary

    except asyncio.CancelledError:
        if pipeline_logger:
            pipeline_logger.warning(
                "Pipeline cancelled"
            )
        raise

    except Exception:
        logger = pipeline_logger or logging.getLogger(
            "iran_ip_discovery.pipeline"
        )

        logger.exception(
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
                config=config
            )
        )

    raise RuntimeError(
        "run_proxy_scan cannot be called from an active event loop; use run_pipeline instead"
    )
