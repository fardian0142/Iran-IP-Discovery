
import argparse
import json
import sys
import time
from pathlib import Path

from downloader import download_source
from processor import process_cidrs
from report import configure_logging


BASE_DIR = Path(__file__).resolve().parent


def load_config(path):
    with open(path, "r", encoding="utf-8") as file:
        config = json.load(file)

    for key in ("source_url", "output_dir", "batch_size"):
        if key not in config:
            raise ValueError(f"Missing config key: {key}")

    if config.get("proxy_scan_enabled", False):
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
                or not isinstance(port, int)
                or isinstance(port, bool)
                or not 1 <= port <= 65535
                or not isinstance(path, str)
                or not path.startswith("/")
            ):
                raise ValueError(
                    f"Invalid validation target: {target}"
                )

    return config


def main():
    parser = argparse.ArgumentParser(
        description="Iran IPv4 CIDR Discovery Pipeline"
    )

    parser.add_argument(
        "--config",
        default=str(BASE_DIR / "config.json")
    )

    args = parser.parse_args()

    config = load_config(args.config)

    output_dir = (
        BASE_DIR / config["output_dir"]
    ).resolve()

    output_dir.mkdir(parents=True, exist_ok=True)

    logger = configure_logging(output_dir)

    started = time.monotonic()

    source_path = output_dir / "source_latest.txt"

    try:
        logger.info("Starting iran-ip-discovery")
        logger.info("Mode: IPv4 CIDR processing")

        download_source(
            config["source_url"],
            source_path,
            timeout=int(
                config.get("request_timeout_seconds", 30)
            ),
            retries=int(
                config.get("download_retries", 4)
            ),
            backoff=int(
                config.get("retry_backoff_seconds", 2)
            ),
            logger=logger
        )

        summary = process_cidrs(
            source_file=source_path,
            output_dir=output_dir,
            batch_size=int(config["batch_size"]),
            allow_single_ipv4=bool(
                config.get("allow_single_ipv4", True)
            ),
            max_prefix_length=int(
                config.get("max_prefix_length", 32)
            ),
            keep_batch_files=bool(
                config.get("keep_batch_files", True)
            ),
            logger=logger
        )

        if config.get("proxy_scan_enabled", False):
            from scanner import run_proxy_scan

            logger.info("Starting endpoint scan")

            normalized_cidrs_file = (
                output_dir / "cidrs" / "normalized_cidrs.txt"
            )

            if not normalized_cidrs_file.is_file():
                raise FileNotFoundError(
                    f"Normalized CIDR file not found: "
                    f"{normalized_cidrs_file}"
                )

            proxy_summary = run_proxy_scan(
                normalized_cidrs_file=normalized_cidrs_file,
                output_dir=output_dir,
                max_ips=int(
                    config.get("proxy_scan_max_ips", 10000)
                ),
                timeout=float(
                    config.get("proxy_scan_timeout_seconds", 1.5)
                ),
                max_concurrent=int(
                    config.get("proxy_scan_max_concurrent", 400)
                ),
                batch_size=int(
                    config.get("proxy_scan_batch_size", 500)
                ),
                max_file_size_mb=int(
                    config.get("proxy_scan_max_file_size_mb", 5)
                ),
                validation_targets=config.get(
                    "validation_targets", []
                ),
                logger=logger
            )

            summary["proxy_scan"] = proxy_summary

        summary["elapsed_seconds"] = round(
            time.monotonic() - started,
            3
        )

        summary["source_url"] = config["source_url"]

        temporary = output_dir / "summary.json.tmp"

        with open(temporary, "w", encoding="utf-8") as file:
            json.dump(
                summary,
                file,
                ensure_ascii=False,
                indent=2
            )
            file.write("\n")
            file.flush()

        temporary.replace(output_dir / "summary.json")

        logger.info(
            "Finished successfully in %s seconds",
            summary["elapsed_seconds"]
        )

        logger.info(
            "Source CIDRs: %s",
            summary["valid_unique_source_cidrs"]
        )

        logger.info(
            "Normalized CIDRs: %s",
            summary["normalized_cidrs"]
        )

        logger.info(
            "Unique IPv4 addresses: %s",
            summary["unique_covered_ipv4_address_count"]
        )

        logger.info(
            "Batch files: %s",
            summary["batch_count"]
        )

        if "proxy_scan" in summary:
            scan_summary = summary["proxy_scan"]

            logger.info(
                "Endpoint scan completed | Sampled IPs: %s | "
                "Candidates: %s",
                scan_summary["sampled_ips"],
                scan_summary["total_found"]
            )

        return 0

    except Exception:
        logger.exception("Pipeline failed")
        return 1

    finally:
        source_path.unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())
