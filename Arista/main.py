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
    with open(path, "r", encoding="utf-8") as handle:
        config = json.load(handle)
    for key in ("source_url", "output_dir", "batch_size"):
        if key not in config:
            raise ValueError(f"Missing config key: {key}")
    return config


def main():
    parser = argparse.ArgumentParser(description="Offline IPv4 CIDR processing pipeline")
    parser.add_argument("--config", default=str(BASE_DIR / "config.json"))
    args = parser.parse_args()
    config = load_config(args.config)
    output_dir = (BASE_DIR / config["output_dir"]).resolve()
    logger = configure_logging(output_dir)
    started = time.monotonic()
    source_path = output_dir / "source_latest.txt"

    try:
        logger.info("Starting iran-ip-discovery")
        logger.info("Processing mode: offline CIDR validation and reporting")
        download_source(
            config["source_url"], source_path,
            timeout=int(config.get("request_timeout_seconds", 30)),
            retries=int(config.get("download_retries", 4)),
            backoff=int(config.get("retry_backoff_seconds", 2)),
            logger=logger
        )
        summary = process_cidrs(
            source_file=source_path,
            output_dir=output_dir,
            batch_size=int(config["batch_size"]),
            allow_single_ipv4=bool(config.get("allow_single_ipv4", True)),
            max_prefix_length=int(config.get("max_prefix_length", 32)),
            keep_batch_files=bool(config.get("keep_batch_files", True)),
            logger=logger
        )
        source_path.unlink(missing_ok=True)
        summary["elapsed_seconds"] = round(time.monotonic() - started, 3)
        summary["source_url"] = config["source_url"]
        temporary = output_dir / "summary.json.tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(summary, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        temporary.replace(output_dir / "summary.json")
        logger.info("Finished successfully in %s seconds", summary["elapsed_seconds"])
        logger.info("Valid CIDRs: %s", summary["valid_unique_cidrs"])
        logger.info("Unique IPv4 addresses covered: %s",
                    summary["unique_covered_ipv4_address_count"])
        logger.info("Batch files created: %s", summary["batch_count"])
        return 0
    except Exception:
        logger.exception("Pipeline failed")
        source_path.unlink(missing_ok=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
