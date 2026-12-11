
import argparse
import ipaddress
import json
import logging
import math
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from downloader import download_source
from processor import process_cidrs
from report import configure_logging


BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent
DEFAULT_CONFIG = BASE_DIR / "config.json"
OUTPUT_DIR = PROJECT_DIR / "output"


def validate_http_url(value, setting_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{setting_name} must be a non-empty string")

    value = value.strip()

    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL in {setting_name}: {value}") from exc

    if (
        parsed.scheme.lower() not in ("http", "https")
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError(f"Invalid HTTP/HTTPS URL in {setting_name}: {value}")

    return value


def validate_hostname(value, setting_name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{setting_name} must be a non-empty hostname")

    value = value.strip().rstrip(".")

    if (
        not value
        or any(char in value for char in "/:@?#")
        or any(char.isspace() for char in value)
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
    ):
        raise ValueError(f"Invalid hostname in {setting_name}: {value}")

    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass

    try:
        normalized = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(
            f"Invalid hostname in {setting_name}: {value}"
        ) from exc

    if len(normalized) > 253:
        raise ValueError(f"Hostname too long in {setting_name}")

    labels = normalized.split(".")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(
                char.isalnum() or char == "-"
                for char in label
            )
        ):
            raise ValueError(
                f"Invalid hostname in {setting_name}: {value}"
            )

    return normalized


def validate_config_targets(config):
    targets = config.get("validation_targets")

    if not isinstance(targets, list) or not targets:
        raise ValueError("validation_targets must be a non-empty list")

    for target in targets:
        if not isinstance(target, dict):
            raise ValueError("Invalid validation target")

        host = validate_hostname(
            target.get("host"),
            "validation_targets.host"
        )

        port = target.get("port")
        http_port = target.get("http_port", 80)
        path = target.get("path", "/")
        proxy_sni = target.get("proxy_sni")

        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise ValueError(
                f"Invalid validation target port: {target}"
            )

        if (
            not isinstance(http_port, int)
            or isinstance(http_port, bool)
            or not 1 <= http_port <= 65535
        ):
            raise ValueError(
                f"Invalid validation target HTTP port: {target}"
            )

        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or any(
                ord(char) < 32 or ord(char) == 127
                for char in path
            )
        ):
            raise ValueError(
                f"Invalid validation target path: {target}"
            )

        target["host"] = host
        target["port"] = port
        target["http_port"] = http_port
        target["path"] = path

        if proxy_sni is not None:
            target["proxy_sni"] = validate_hostname(
                proxy_sni,
                "validation_targets.proxy_sni"
            )


def load_config(path):
    config_path = Path(path)

    try:
        with open(config_path, "r", encoding="utf-8") as file:
            config = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON configuration: {exc}"
        ) from exc

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object")

    has_single = "source_url" in config
    has_multiple = "source_urls" in config

    if has_single and has_multiple:
        raise ValueError(
            "Cannot use both 'source_url' and 'source_urls'"
        )

    if not has_single and not has_multiple:
        raise ValueError(
            "Missing config key: 'source_url' or 'source_urls'"
        )

    if has_single:
        config["source_urls"] = [
            validate_http_url(
                config["source_url"],
                "source_url"
            )
        ]
        del config["source_url"]
    else:
        urls = config["source_urls"]

        if not isinstance(urls, list) or not urls:
            raise ValueError(
                "source_urls must be a non-empty list"
            )

        config["source_urls"] = [
            validate_http_url(url, "source_urls")
            for url in urls
        ]

    if len(set(config["source_urls"])) != len(config["source_urls"]):
        raise ValueError("Duplicate URLs found in source_urls")

    defaults = {
        "max_prefix_length": 32,
        "request_timeout_seconds": 30,
        "download_retries": 4,
        "retry_backoff_seconds": 2,
        "allow_single_ipv4": True,
        "keep_batch_files": True,
        "proxy_scan_enabled": False,
        "proxy_scan_max_ips": 10000,
        "proxy_scan_timeout_seconds": 1.5,
        "proxy_scan_max_concurrent": 400,
        "proxy_scan_batch_size": 500,
        "proxy_scan_max_file_size_mb": 5,
        "proxy_scan_http_forward_enabled": True,
        "proxy_scan_socks4_classic_fallback_enabled": True,
        "proxy_scan_verify_target_tls": True,
        "proxy_scan_max_response_header_bytes": 16384,
        "proxy_scan_read_chunk_size": 16384
    }

    for key, default in defaults.items():
        config.setdefault(key, default)

    if (
        "batch_size" not in config
        or not isinstance(config["batch_size"], int)
        or isinstance(config["batch_size"], bool)
        or config["batch_size"] < 1
    ):
        raise ValueError("batch_size must be a positive integer")

    integer_settings = {
        "max_prefix_length": (0, 32),
        "request_timeout_seconds": (1, 300),
        "download_retries": (1, 20),
        "retry_backoff_seconds": (0, 60),
        "proxy_scan_max_ips": (1, 10_000_000),
        "proxy_scan_max_concurrent": (1, 2000),
        "proxy_scan_batch_size": (1, 100_000),
        "proxy_scan_max_file_size_mb": (1, 1024),
        "proxy_scan_max_response_header_bytes": (1024, 1048576),
        "proxy_scan_read_chunk_size": (1024, 1048576)
    }

    for key, (minimum, maximum) in integer_settings.items():
        value = config[key]

        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < minimum
            or value > maximum
        ):
            raise ValueError(
                f"{key} must be an integer between "
                f"{minimum} and {maximum}"
            )

    timeout = config["proxy_scan_timeout_seconds"]

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or not 0.1 <= timeout <= 60
    ):
        raise ValueError(
            "proxy_scan_timeout_seconds must be between 0.1 and 60"
        )

    config["proxy_scan_timeout_seconds"] = float(timeout)

    boolean_settings = (
        "allow_single_ipv4",
        "keep_batch_files",
        "proxy_scan_enabled",
        "proxy_scan_http_forward_enabled",
        "proxy_scan_socks4_classic_fallback_enabled",
        "proxy_scan_verify_target_tls"
    )

    for key in boolean_settings:
        if not isinstance(config[key], bool):
            raise ValueError(f"{key} must be a boolean")

    if config["proxy_scan_enabled"]:
        validate_config_targets(config)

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
                indent=2,
                allow_nan=False
            )
            file.write("\n")
            file.flush()
            import os
            os.fsync(file.fileno())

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

    if not isinstance(tcp, dict):
        tcp = {}

    if not isinstance(tls, dict):
        tls = {}

    if not isinstance(protocol, dict):
        protocol = {}

    protocols = protocol.get("protocols", {})

    if not isinstance(protocols, dict):
        protocols = {}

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
        protocols.get("http", 0),
        protocols.get("https", 0),
        protocols.get("socks4", 0),
        protocols.get("socks5", 0)
    )


def download_sources(source_urls, output_dir, config, logger):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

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
                raise ValueError(
                    "Downloaded source file is empty or missing"
                )

            with open(
                temp_source_path,
                "r",
                encoding="utf-8",
                errors="replace"
            ) as file:
                content = file.read()

            if not content.strip():
                raise ValueError(
                    "Downloaded source contains no usable text"
                )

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
    temporary_path = output_dir / "source_latest.txt.tmp"

    try:
        with open(temporary_path, "w", encoding="utf-8") as file:
            file.write("\n".join(combined_content))
            file.flush()

            import os
            os.fsync(file.fileno())

        if not temporary_path.is_file() or temporary_path.stat().st_size == 0:
            raise ValueError("Combined source file is empty")

        temporary_path.replace(source_path)

    finally:
        temporary_path.unlink(missing_ok=True)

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
                config=config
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
