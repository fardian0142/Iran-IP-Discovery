
import argparse
import json
import logging
import sys
import time
from pathlib import Path

from downloader import download_source
from processor import process_cidrs
from report import configure_logging


BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent
DEFAULT_CONFIG = BASE_DIR / "config.json"
OUTPUT_DIR = PROJECT_DIR / "output"


def load_config(path):
    with open(path, "r", encoding="utf-8") as file:
        config = json.load(file)

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object")

    has_single = "source_url" in config
    has_multiple = "source_urls" in config

    if has_single and has_multiple:
        raise ValueError("Cannot use both 'source_url' and 'source_urls'")

    if not has_single and not has_multiple:
        raise ValueError("Missing config key: 'source_url' or 'source_urls'")

    if has_single:
        url = config["source_url"]

        if not isinstance(url, str) or not url.strip():
            raise ValueError("source_url must be a non-empty string")

        config["source_urls"] = [url.strip()]
        del config["source_url"]

    else:
        urls = config["source_urls"]

        if not isinstance(urls, list) or not urls:
            raise ValueError("source_urls must be a non-empty list")

        valid_urls = []

        for url in urls:
            if not isinstance(url, str) or not url.strip():
                raise ValueError(
                    "Each entry in source_urls must be a non-empty string"
                )

            valid_urls.append(url.strip())

        config["source_urls"] = valid_urls

    if len(set(config["source_urls"])) != len(config["source_urls"]):
        raise ValueError("Duplicate URLs found in source_urls")

    if "batch_size" not in config:
        raise ValueError("Missing config key: batch_size")

    defaults = {
        "max_prefix_length": 32,
        "request_timeout_seconds": 30,
        "download_retries": 4,
        "retry_backoff_seconds": 2,
        "proxy_scan_max_ips": 10000,
        "proxy_scan_max_concurrent": 400,
        "proxy_scan_batch_size": 500,
        "proxy_scan_max_file_size_mb": 5
    }

    for key, default in defaults.items():
        config.setdefault(key, default)

    integer_settings = {
        "batch_size": (1, None),
        "max_prefix_length": (0, 32),
        "request_timeout_seconds": (1, 300),
        "download_retries": (1, 20),
        "retry_backoff_seconds": (0, 60),
        "proxy_scan_max_ips": (1, 10_000_000),
        "proxy_scan_max_concurrent": (1, 2000),
        "proxy_scan_batch_size": (1, 100_000),
        "proxy_scan_max_file_size_mb": (1, 1024)
    }

    for key, (minimum, maximum) in integer_settings.items():
        value = config.get(key)

        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < minimum
            or (maximum is not None and value > maximum)
        ):
            if maximum is None:
                expected = f"at least {minimum}"
            else:
                expected = f"between {minimum} and {maximum}"

            raise ValueError(f"{key} must be an integer {expected}")

    timeout = config.get("proxy_scan_timeout_seconds", 1.5)

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not 0.1 <= timeout <= 60
    ):
        raise ValueError(
            "proxy_scan_timeout_seconds must be between 0.1 and 60"
        )

    config["proxy_scan_timeout_seconds"] = float(timeout)

    boolean_settings = (
        "allow_single_ipv4",
        "keep_batch_files",
        "proxy_scan_enabled"
    )

    for key in boolean_settings:
        if key in config and not isinstance(config[key], bool):
            raise ValueError(f"{key} must be a boolean")

    config.setdefault("allow_single_ipv4", True)
    config.setdefault("keep_batch_files", True)
    config.setdefault("proxy_scan_enabled", False)

    cache_defaults = {
        "enabled": False,
        "path": "output/cache/proxy_scan_cache.sqlite",
        "ttl_days": 60,
        "max_entries": 200000
    }

    cache_config = config.get("proxy_scan_cache", {})

    if not isinstance(cache_config, dict):
        raise ValueError("proxy_scan_cache must be a JSON object")

    for key, default in cache_defaults.items():
        cache_config.setdefault(key, default)

    if not isinstance(cache_config["enabled"], bool):
        raise ValueError("proxy_scan_cache.enabled must be a boolean")

    cache_path = cache_config["path"]

    if (
        not isinstance(cache_path, str)
        or not cache_path.strip()
    ):
        raise ValueError(
            "proxy_scan_cache.path must be a non-empty string"
        )

    cache_config["path"] = cache_path.strip()

    cache_integer_settings = {
        "ttl_days": (1, 3650),
        "max_entries": (1000, 5_000_000)
    }

    for key, (minimum, maximum) in cache_integer_settings.items():
        value = cache_config[key]

        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not minimum <= value <= maximum
        ):
            raise ValueError(
                f"proxy_scan_cache.{key} must be an integer "
                f"between {minimum} and {maximum}"
            )

    config["proxy_scan_cache"] = cache_config

    if config["proxy_scan_enabled"]:
        targets = config.get("validation_targets")

        if not isinstance(targets, list) or not targets:
            raise ValueError(
                "validation_targets must be a non-empty list"
            )

        for target in targets:
            if not isinstance(target, dict):
                raise ValueError("Invalid validation target")

            host = target.get("host")
            port = target.get("port")
            path = target.get("path", "/")

            if (
                not isinstance(host, str)
                or not host.strip()
                or any(char in host for char in "/:@?#")
                or any(char.isspace() for char in host)
                or not isinstance(port, int)
                or isinstance(port, bool)
                or not 1 <= port <= 65535
                or not isinstance(path, str)
                or not path.startswith("/")
                or "\r" in path
                or "\n" in path
            ):
                raise ValueError(
                    f"Invalid validation target: {target}"
                )

            target["host"] = host.strip()
            target["path"] = path

    return config


def save_summary(summary, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    summary_path = output_dir / "summary.json"
    temporary_path = output_dir / "summary.json.tmp"

    try:
        with open(temporary_path, "w", encoding="utf-8") as file:
            json.dump(
                summary,
                file,
                ensure_ascii=False,
                indent=2
            )
            file.write("\n")
            file.flush()

        temporary_path.replace(summary_path)

    finally:
        temporary_path.unlink(missing_ok=True)


def log_summary(logger, summary):
    logger.info(
        "Source CIDRs: %s",
        summary.get("valid_unique_source_cidrs", 0)
    )

    logger.info(
        "Normalized CIDRs: %s",
        summary.get("normalized_cidrs", 0)
    )

    logger.info(
        "Unique IPv4 addresses: %s",
        summary.get("unique_covered_ipv4_address_count", 0)
    )

    logger.info(
        "Batch files: %s",
        summary.get("batch_count", 0)
    )

    scan_summary = summary.get("proxy_scan")

    if not isinstance(scan_summary, dict):
        return

    tcp = scan_summary.get("tcp", {})
    tls = scan_summary.get("tls", {})
    protocol = scan_summary.get("protocol_check", {})
    cache = scan_summary.get("cache", {})

    logger.info(
        "Endpoint scan completed | Sampled IPs: %s | "
        "TCP checks: %s | TCP open: %s | "
        "TLS checks: %s | TLS open: %s",
        scan_summary.get("sampled_ips", 0),
        tcp.get("actual_checks", tcp.get("total_checks", 0)),
        tcp.get("open_endpoints", 0),
        tls.get("actual_checks", tls.get("total_checks", 0)),
        tls.get("tls_open", 0)
    )

    logger.info(
        "Protocol validation | Checks: %s | "
        "HTTP: %s | HTTPS: %s | SOCKS4: %s | SOCKS5: %s",
        protocol.get("actual_checks", protocol.get("total_checks", 0)),
        protocol.get("protocols", {}).get("http", 0),
        protocol.get("protocols", {}).get("https", 0),
        protocol.get("protocols", {}).get("socks4", 0),
        protocol.get("protocols", {}).get("socks5", 0)
    )

    if isinstance(cache, dict) and cache.get("enabled"):
        logger.info(
            "Scan cache statistics: %s",
            cache.get("stats", {})
        )


def download_sources(source_urls, output_dir, config, logger):
    combined_content = []
    successful_sources = []
    failed_sources = []

    total_sources = len(source_urls)

    for index, url in enumerate(source_urls, start=1):
        temp_source_path = output_dir / f"source_temp_{index}.txt"

        logger.info(
            "Downloading source %s/%s: %s",
            index,
            total_sources,
            url
        )

        try:
            downloaded_bytes = download_source(
                url,
                temp_source_path,
                timeout=config["request_timeout_seconds"],
                retries=config["download_retries"],
                backoff=config["retry_backoff_seconds"],
                logger=logger
            )

            if (
                not temp_source_path.is_file()
                or temp_source_path.stat().st_size == 0
            ):
                raise ValueError("Downloaded source file is empty or missing")

            with open(
                temp_source_path,
                "r",
                encoding="utf-8",
                errors="replace"
            ) as file:
                content = file.read()

            if not content.strip():
                raise ValueError("Downloaded source contains no usable text")

            combined_content.append(content)
            successful_sources.append({
                "url": url,
                "downloaded_bytes": downloaded_bytes
            })

            logger.info(
                "Source downloaded successfully: %s | Bytes: %s",
                url,
                downloaded_bytes
            )

        except Exception as exc:
            failed_sources.append({
                "url": url,
                "error": str(exc)
            })

            logger.exception(
                "Source download failed, continuing with next source: %s",
                url
            )

        finally:
            try:
                temp_source_path.unlink(missing_ok=True)
            except OSError:
                logger.warning(
                    "Could not remove temporary source file: %s",
                    temp_source_path
                )

    if not combined_content:
        raise RuntimeError(
            "All configured sources failed or returned empty content"
        )

    source_path = output_dir / "source_latest.txt"

    with open(source_path, "w", encoding="utf-8") as file:
        file.write("\n".join(combined_content))
        file.flush()

    if not source_path.is_file() or source_path.stat().st_size == 0:
        raise ValueError("Combined source file is empty")

    logger.info(
        "Source download completed | Successful: %s/%s | Failed: %s",
        len(successful_sources),
        total_sources,
        len(failed_sources)
    )

    return source_path, successful_sources, failed_sources


def main():
    parser = argparse.ArgumentParser(
        description="Iran IPv4 CIDR Discovery Pipeline"
    )

    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG)
    )

    args = parser.parse_args()

    started = time.monotonic()
    source_path = OUTPUT_DIR / "source_latest.txt"
    logger = None

    try:
        config = load_config(args.config)

        OUTPUT_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        logger = configure_logging(OUTPUT_DIR)

        logger.info("Starting iran-ip-discovery")
        logger.info("Mode: IPv4 CIDR discovery pipeline")
        logger.info("Output directory: %s", OUTPUT_DIR)

        logger.info("Stage 1: Downloading CIDR sources")

        source_path, successful_sources, failed_sources = download_sources(
            source_urls=config["source_urls"],
            output_dir=OUTPUT_DIR,
            config=config,
            logger=logger
        )

        logger.info("Stage 2: Processing IPv4 CIDRs")

        summary = process_cidrs(
            source_file=source_path,
            output_dir=OUTPUT_DIR,
            batch_size=config["batch_size"],
            allow_single_ipv4=config["allow_single_ipv4"],
            max_prefix_length=config["max_prefix_length"],
            keep_batch_files=config["keep_batch_files"],
            logger=logger
        )

        if not isinstance(summary, dict):
            raise TypeError(
                "process_cidrs must return a summary dictionary"
            )

        if config["proxy_scan_enabled"]:
            logger.info("Stage 3: Starting TCP/TLS pipeline")

            normalized_cidrs_file = (
                OUTPUT_DIR
                / "cidrs"
                / "normalized_cidrs.txt"
            )

            if not normalized_cidrs_file.is_file():
                raise FileNotFoundError(
                    f"Normalized CIDR file not found: "
                    f"{normalized_cidrs_file}"
                )

            from scanner import run_proxy_scan

            proxy_summary = run_proxy_scan(
                normalized_cidrs_file=normalized_cidrs_file,
                output_dir=OUTPUT_DIR,
                max_ips=config["proxy_scan_max_ips"],
                timeout=config["proxy_scan_timeout_seconds"],
                max_concurrent=config["proxy_scan_max_concurrent"],
                batch_size=config["proxy_scan_batch_size"],
                max_file_size_mb=config["proxy_scan_max_file_size_mb"],
                validation_targets=config.get("validation_targets", []),
                logger=logger,
                cache_config=config["proxy_scan_cache"]
            )

            if not isinstance(proxy_summary, dict):
                raise TypeError(
                    "run_proxy_scan must return a summary dictionary"
                )

            summary["proxy_scan"] = proxy_summary

        summary["source_urls"] = config["source_urls"]
        summary["successful_sources"] = successful_sources
        summary["failed_sources"] = failed_sources
        summary["source_download_summary"] = {
            "total": len(config["source_urls"]),
            "successful": len(successful_sources),
            "failed": len(failed_sources)
        }

        summary["elapsed_seconds"] = round(
            time.monotonic() - started,
            3
        )

        save_summary(summary, OUTPUT_DIR)

        logger.info("Pipeline finished successfully")

        logger.info(
            "Source summary | Total: %s | Successful: %s | Failed: %s",
            len(config["source_urls"]),
            len(successful_sources),
            len(failed_sources)
        )

        logger.info(
            "Total execution time: %s seconds",
            summary["elapsed_seconds"]
        )

        log_summary(logger, summary)

        return 0

    except KeyboardInterrupt:
        if logger:
            logger.warning("Pipeline interrupted by user")
        return 130

    except Exception:
        if logger:
            logger.exception("Pipeline failed")
        else:
            logging.exception("Pipeline failed before logger initialization")

        return 1

    finally:
        try:
            source_path.unlink(missing_ok=True)
        except OSError:
            if logger:
                logger.warning(
                    "Could not remove temporary source file: %s",
                    source_path
                )


if __name__ == "__main__":
    sys.exit(main())
