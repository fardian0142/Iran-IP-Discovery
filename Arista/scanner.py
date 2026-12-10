
import asyncio
import json
import logging
import time
from pathlib import Path

from sampler import sample_ips
from tcp_scan import run_tcp_scan, save_tcp_results
from tls_scan import run_tls_scan, save_tls_results
from protocol_check import run_protocol_check, save_protocol_results
from cache import ScanCache


def clean_logs(output_dir):
    log_dir = Path(output_dir) / "logs"

    if log_dir.exists():
        for log_file in log_dir.glob("*.log"):
            if log_file.is_file():
                log_file.unlink()

    log_dir.mkdir(parents=True, exist_ok=True)


def create_stage_logger(name, output_dir):
    log_dir = Path(output_dir) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(f"iran_ip_discovery.{name}")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.propagate = False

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
            finally:
                logger.removeHandler(handler)


async def run_pipeline(
    normalized_cidrs_file,
    output_dir,
    max_ips,
    timeout,
    max_concurrent,
    batch_size,
    validation_targets,
    cache_config=None
):
    started = time.monotonic()

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    clean_logs(output_dir)

    stage_loggers = []
    cache = None

    try:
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

        if (
            isinstance(cache_config, dict)
            and cache_config.get("enabled", False)
        ):
            cache = ScanCache(cache_config)

            cache_stats = cache.stats()

            pipeline_logger.info(
                "Scan cache initialized | Entries: %s | TTL: %s days | Max entries: %s",
                cache_stats.get("entries", 0),
                cache_config.get("ttl_days", 60),
                cache_config.get("max_entries", 200000)
            )
        else:
            pipeline_logger.info("Scan cache disabled")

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

        tcp_result = await run_tcp_scan(
            ips=ips,
            timeout=timeout,
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            logger=tcp_logger,
            cache=cache
        )

        save_tcp_results(
            tcp_result,
            output_dir
        )

        tcp_logger.info(
            "Stage 2 completed | Planned: %s | Actual: %s | Cached skips: %s | Open endpoints: %s",
            tcp_result["total_checks"],
            tcp_result.get(
                "actual_checks",
                tcp_result["total_checks"]
            ),
            tcp_result.get("skipped_cached", 0),
            tcp_result["open_endpoints"]
        )

        tls_logger.info(
            "Stage 3 started: TLS discovery"
        )

        tls_result = await run_tls_scan(
            tcp_candidates=tcp_result["candidates"],
            validation_targets=validation_targets,
            timeout=max(timeout, 2.5),
            max_concurrent=max(
                1,
                min(max_concurrent, 150)
            ),
            logger=tls_logger,
            cache=cache
        )

        save_tls_results(
            tls_result,
            output_dir
        )

        tls_logger.info(
            "Stage 3 completed | Planned: %s | Actual: %s | Cached skips: %s | TLS endpoints: %s",
            tls_result.get(
                "planned_checks",
                tls_result["total_checks"]
            ),
            tls_result.get(
                "actual_checks",
                tls_result["total_checks"]
            ),
            tls_result.get("skipped_cached", 0),
            tls_result["tls_open"]
        )

        protocol_logger.info(
            "Stage 4 started: Proxy protocol validation"
        )

        protocol_result = await run_protocol_check(
            tcp_candidates=tcp_result["protocol_candidates"],
            validation_targets=validation_targets,
            timeout=max(timeout, 2.5),
            max_concurrent=max(
                1,
                min(max_concurrent, 150)
            ),
            logger=protocol_logger,
            cache=cache
        )

        save_protocol_results(
            protocol_result,
            output_dir
        )

        protocol_counts = protocol_result["protocols"]

        protocol_logger.info(
            "Stage 4 completed | Planned jobs: %s | Actual checks: %s | Cached skips: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s",
            protocol_result["total_jobs"],
            protocol_result.get(
                "actual_checks",
                protocol_result["total_checks"]
            ),
            protocol_result.get("skipped_cached", 0),
            protocol_counts["http"],
            protocol_counts["https"],
            protocol_counts["socks4"],
            protocol_counts["socks5"]
        )

        cache_summary = {
            "enabled": cache is not None,
            "stats": cache.stats() if cache else {}
        }

        elapsed = round(
            time.monotonic() - started,
            3
        )

        summary = {
            "sampled_ips": len(ips),
            "tcp": {
                "total_checks": tcp_result["total_checks"],
                "actual_checks": tcp_result.get(
                    "actual_checks",
                    tcp_result["total_checks"]
                ),
                "skipped_cached": tcp_result.get(
                    "skipped_cached",
                    0
                ),
                "open_endpoints": tcp_result["open_endpoints"],
                "elapsed_seconds": tcp_result["elapsed_seconds"]
            },
            "tls": {
                "total_checks": tls_result["total_checks"],
                "planned_checks": tls_result.get(
                    "planned_checks",
                    tls_result["total_checks"]
                ),
                "actual_checks": tls_result.get(
                    "actual_checks",
                    tls_result["total_checks"]
                ),
                "skipped_cached": tls_result.get(
                    "skipped_cached",
                    0
                ),
                "tls_open": tls_result["tls_open"],
                "sni_hosts": tls_result["sni_hosts"],
                "elapsed_seconds": tls_result["elapsed_seconds"]
            },
            "protocol_check": {
                "total_endpoints": protocol_result["total_endpoints"],
                "total_targets": protocol_result["total_targets"],
                "total_jobs": protocol_result["total_jobs"],
                "total_checks": protocol_result["total_checks"],
                "actual_checks": protocol_result.get(
                    "actual_checks",
                    protocol_result["total_checks"]
                ),
                "skipped_cached": protocol_result.get(
                    "skipped_cached",
                    0
                ),
                "protocols": protocol_counts,
                "elapsed_seconds": protocol_result["elapsed_seconds"]
            },
            "cache": cache_summary,
            "sampling_elapsed_seconds": sampling_elapsed,
            "total_elapsed_seconds": elapsed
        }

        summary_path = (
            output_dir / "proxy_scan_summary.json"
        )
        temporary = summary_path.with_suffix(".tmp")

        with open(
            temporary,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(
                summary,
                file,
                ensure_ascii=False,
                indent=2
            )
            file.write("\n")

        temporary.replace(summary_path)

        pipeline_logger.info(
            "Pipeline completed | Sampled: %s | TCP open: %s | TLS open: %s | HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s | Duration: %ss",
            len(ips),
            tcp_result["open_endpoints"],
            tls_result["tls_open"],
            protocol_counts["http"],
            protocol_counts["https"],
            protocol_counts["socks4"],
            protocol_counts["socks5"],
            elapsed
        )

        if cache:
            pipeline_logger.info(
                "Cache summary | %s",
                cache_summary["stats"]
            )

        return summary

    finally:
        try:
            if cache is not None:
                cache.close()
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
    cache_config=None
):
    return asyncio.run(
        run_pipeline(
            normalized_cidrs_file=normalized_cidrs_file,
            output_dir=output_dir,
            max_ips=max_ips,
            timeout=timeout,
            max_concurrent=max_concurrent,
            batch_size=batch_size,
            validation_targets=validation_targets,
            cache_config=cache_config
        )
    )
