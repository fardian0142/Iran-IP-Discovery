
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
        finally:
            handler.close()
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

    temporary = path.with_suffix(path.suffix + ".tmp")

    try:
        with temporary.open("w", encoding="utf-8") as file:
            json.dump(
                data,
                file,
                ensure_ascii=False,
                indent=2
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


def validate_stage_result(result, stage_name):
    if not isinstance(result, dict):
        raise RuntimeError(
            f"{stage_name} returned an invalid result"
        )

    return result


def normalize_candidates(tcp_result):
    candidates = tcp_result.get("candidates")

    if not isinstance(candidates, (list, tuple, set)):
        raise RuntimeError(
            "TCP scan did not return a valid candidates collection"
        )

    normalized = list(candidates)

    if len(normalized) != len(set(normalized)):
        normalized = list(dict.fromkeys(normalized))

    return normalized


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

        pipeline_logger.info("Pipeline started")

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

        if not ips:
            raise RuntimeError(
                "IP sampling returned no addresses"
            )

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
            timeout=max(timeout, 2.5),
            max_concurrent=max(
                1,
                min(max_concurrent, 150)
            ),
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
            "Stage 3 completed | Checks: %s | TLS endpoints: %s | Duration: %ss",
            tls_checks,
            tls_open,
            tls_elapsed
        )

        protocol_logger.info(
            "Stage 4 started: Proxy protocol validation"
        )

        protocol_started = time.monotonic()

        protocol_result = await run_protocol_check(
            tcp_candidates=tcp_candidates,
            validation_targets=validation_targets,
            timeout=max(timeout, 2.5),
            max_concurrent=max(
                1,
                min(max_concurrent, 150)
            ),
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
            for protocol in (
                "http",
                "https",
                "socks4",
                "socks5"
            )
        }

        protocol_checks = (
            get_result_count(protocol_result, "actual_checks")
            or get_result_count(protocol_result, "total_checks")
        )

        protocol_logger.info(
            "Stage 4 completed | Endpoints: %s | Jobs: %s | Checks: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Duration: %ss",
            get_result_count(protocol_result, "total_endpoints"),
            get_result_count(protocol_result, "total_jobs"),
            protocol_checks,
            protocol_counts["http"],
            protocol_counts["https"],
            protocol_counts["socks4"],
            protocol_counts["socks5"],
            protocol_elapsed
        )

        elapsed = round(
            time.monotonic() - started,
            3
        )

        summary = {
            "sampled_ips": len(ips),
            "tcp": {
                "total_checks": get_result_count(
                    tcp_result,
                    "total_checks"
                ),
                "actual_checks": tcp_checks,
                "open_endpoints": tcp_open,
                "candidate_endpoints": len(tcp_candidates),
                "elapsed_seconds": get_result_value(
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
                "planned_checks": get_result_count(
                    tls_result,
                    "planned_checks"
                ) or get_result_count(
                    tls_result,
                    "total_checks"
                ),
                "actual_checks": tls_checks,
                "tls_open": tls_open,
                "sni_hosts": get_result_value(
                    tls_result,
                    "sni_hosts",
                    {}
                ),
                "elapsed_seconds": get_result_value(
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
                "elapsed_seconds": get_result_value(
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
            "total_elapsed_seconds": elapsed
        }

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
