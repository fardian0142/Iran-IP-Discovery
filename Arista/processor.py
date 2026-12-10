
import ipaddress
import json
import os
import re
import shutil
import time
from collections import Counter
from pathlib import Path


class ProcessingError(Exception):
    pass


def parse_networks(
    raw_line,
    line_number,
    allow_single_ipv4,
    max_prefix_length
):
    value = raw_line.split("#", 1)[0].strip()

    if not value:
        return []

    try:
        if "-" in value and "/" not in value:
            parts = value.split("-")

            if len(parts) != 2:
                raise ValueError("Invalid IPv4 range format")

            start_address = ipaddress.ip_address(parts[0].strip())
            end_address = ipaddress.ip_address(parts[1].strip())

            if (
                start_address.version != 4
                or end_address.version != 4
            ):
                raise ValueError("Only IPv4 ranges are supported")

            if int(start_address) > int(end_address):
                raise ValueError("IPv4 range start exceeds its end")

            networks = list(
                ipaddress.summarize_address_range(
                    start_address,
                    end_address
                )
            )

        elif "/" not in value:
            if not allow_single_ipv4:
                raise ValueError("Single IP entries are disabled")

            address = ipaddress.ip_address(value)

            if address.version != 4:
                raise ValueError("Only IPv4 is supported")

            networks = [
                ipaddress.ip_network(f"{address}/32")
            ]

        else:
            network = ipaddress.ip_network(
                value,
                strict=False
            )

            if network.version != 4:
                raise ValueError("Only IPv4 networks are supported")

            networks = [network]

        for network in networks:
            if network.prefixlen > max_prefix_length:
                raise ValueError(
                    f"Prefix /{network.prefixlen} exceeds maximum "
                    f"/{max_prefix_length}"
                )

        return networks

    except ValueError as exc:
        raise ProcessingError(
            f"Line {line_number}: {exc}; value={value!r}"
        ) from exc


def parse_network(
    raw_line,
    line_number,
    allow_single_ipv4,
    max_prefix_length
):
    networks = parse_networks(
        raw_line,
        line_number,
        allow_single_ipv4,
        max_prefix_length
    )

    if not networks:
        return None

    if len(networks) != 1:
        raise ProcessingError(
            f"Line {line_number}: IPv4 range expands into multiple CIDRs"
        )

    return networks[0]


def atomic_write_lines(path, lines):
    path = Path(path)
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = path.with_suffix(
        path.suffix + ".tmp"
    )

    try:
        with open(
            temporary,
            "w",
            encoding="utf-8",
            newline="\n"
        ) as file:
            for line in lines:
                file.write(f"{line}\n")

            file.flush()
            os.fsync(file.fileno())

        os.replace(
            temporary,
            path
        )

    finally:
        temporary.unlink(missing_ok=True)


def atomic_write_json(path, data):
    path = Path(path)
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = path.with_suffix(
        path.suffix + ".tmp"
    )

    try:
        with open(
            temporary,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(
                data,
                file,
                ensure_ascii=False,
                indent=2
            )

            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        os.replace(
            temporary,
            path
        )

    finally:
        temporary.unlink(missing_ok=True)


def save_source(source_file, output_dir):
    source_dir = output_dir / "cidrs"

    source_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    destination = source_dir / "source_cidrs.txt"
    temporary = destination.with_suffix(".txt.tmp")

    try:
        shutil.copyfile(
            source_file,
            temporary
        )

        os.replace(
            temporary,
            destination
        )

    finally:
        temporary.unlink(missing_ok=True)

    return destination


def create_batches(networks, batch_dir, batch_size):
    batch_dir = Path(batch_dir)

    batch_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    active_files = set()
    batch_count = 0

    for start in range(
        0,
        len(networks),
        batch_size
    ):
        batch_count += 1

        filename = f"batch_{batch_count:05d}.txt"
        active_files.add(filename)

        chunk = networks[
            start:start + batch_size
        ]

        atomic_write_lines(
            batch_dir / filename,
            (
                str(network)
                for network in chunk
            )
        )

    for old_file in batch_dir.glob("batch_*.txt"):
        if old_file.name not in active_files:
            old_file.unlink()

    return batch_count


def process_cidrs(
    source_file,
    output_dir,
    batch_size=5000,
    allow_single_ipv4=True,
    max_prefix_length=32,
    keep_batch_files=True,
    logger=None
):
    started = time.monotonic()

    if (
        not isinstance(batch_size, int)
        or isinstance(batch_size, bool)
        or batch_size < 1
    ):
        raise ValueError(
            "batch_size must be a positive integer"
        )

    if (
        not isinstance(max_prefix_length, int)
        or isinstance(max_prefix_length, bool)
        or not 0 <= max_prefix_length <= 32
    ):
        raise ValueError(
            "max_prefix_length must be between 0 and 32"
        )

    if not isinstance(allow_single_ipv4, bool):
        raise ValueError(
            "allow_single_ipv4 must be a boolean"
        )

    if not isinstance(keep_batch_files, bool):
        raise ValueError(
            "keep_batch_files must be a boolean"
        )

    source_file = Path(source_file)
    output_dir = Path(output_dir)

    cidrs_dir = output_dir / "cidrs"
    batch_dir = output_dir / "batches"

    output_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    if not source_file.is_file():
        raise ProcessingError(
            f"Source file does not exist: {source_file}"
        )

    if source_file.stat().st_size == 0:
        raise ProcessingError(
            "Source file is empty"
        )

    stage_times = {}

    stage_started = time.monotonic()

    save_source(
        source_file,
        output_dir
    )

    stage_times["source_backup_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    if logger:
        logger.info(
            "Stage 1: Source backup completed"
        )

    stage_started = time.monotonic()

    networks = []
    seen = set()
    invalid = []

    prefix_counts = Counter()

    input_lines = 0
    blank_lines = 0
    duplicate_count = 0
    parsed_network_count = 0
    single_ip_count = 0
    range_entry_count = 0
    range_network_count = 0

    with open(
        source_file,
        "r",
        encoding="utf-8-sig",
        errors="replace"
    ) as file:

        for line_number, raw_line in enumerate(
            file,
            start=1
        ):
            input_lines += 1

            value = raw_line.split(
                "#",
                1
            )[0].strip()

            if not value:
                blank_lines += 1
                continue

            try:
                parsed_networks = parse_networks(
                    raw_line,
                    line_number,
                    allow_single_ipv4,
                    max_prefix_length
                )

            except ProcessingError as exc:
                invalid.append(str(exc))
                continue

            if not parsed_networks:
                blank_lines += 1
                continue

            parsed_network_count += 1

            if "-" in value and "/" not in value:
                range_entry_count += 1
                range_network_count += len(parsed_networks)

            elif "/" not in value:
                single_ip_count += 1

            for network in parsed_networks:
                canonical = str(network)

                if canonical in seen:
                    duplicate_count += 1
                    continue

                seen.add(canonical)
                networks.append(network)

                prefix_counts[
                    str(network.prefixlen)
                ] += 1

            if logger and input_lines % 10000 == 0:
                logger.info(
                    "Parsing progress: %s lines | "
                    "Unique CIDRs: %s | Invalid: %s",
                    input_lines,
                    len(networks),
                    len(invalid)
                )

    if not networks:
        raise ProcessingError(
            "No valid IPv4 CIDRs found. Empty output rejected."
        )

    listed_addresses = sum(
        network.num_addresses
        for network in networks
    )

    stage_times["parsing_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    if logger:
        logger.info(
            "Stage 2: Parsing completed | "
            "Valid CIDRs: %s | Invalid: %s | Duplicates: %s | "
            "Single IPs: %s | Ranges: %s",
            len(networks),
            len(invalid),
            duplicate_count,
            single_ip_count,
            range_entry_count
        )

    stage_started = time.monotonic()

    normalized = list(
        ipaddress.collapse_addresses(networks)
    )

    normalized.sort(
        key=lambda network: (
            int(network.network_address),
            network.prefixlen
        )
    )

    unique_addresses = sum(
        network.num_addresses
        for network in normalized
    )

    atomic_write_lines(
        cidrs_dir / "normalized_cidrs.txt",
        (
            str(network)
            for network in normalized
        )
    )

    stage_times["normalization_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    if logger:
        logger.info(
            "Stage 3: Normalization completed | "
            "Before: %s | After: %s",
            len(networks),
            len(normalized)
        )

    stage_started = time.monotonic()

    if keep_batch_files:
        batch_count = create_batches(
            normalized,
            batch_dir,
            batch_size
        )

    else:
        if batch_dir.exists():
            shutil.rmtree(batch_dir)

        batch_count = 0

    stage_times["batch_generation_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    if logger:
        logger.info(
            "Stage 4: Batch generation completed | "
            "Batches: %s",
            batch_count
        )

    stage_started = time.monotonic()

    atomic_write_lines(
        output_dir / "invalid_entries.txt",
        invalid
    )

    normalized_prefix_counts = Counter(
        str(network.prefixlen)
        for network in normalized
    )

    stage_times["output_generation_seconds"] = round(
        time.monotonic() - stage_started,
        3
    )

    summary = {
        "input_lines": input_lines,
        "blank_or_comment_lines": blank_lines,
        "parsed_source_entries": parsed_network_count,
        "single_ipv4_entries": single_ip_count,
        "ipv4_range_entries": range_entry_count,
        "ipv4_range_generated_cidrs": range_network_count,
        "valid_unique_source_cidrs": len(networks),
        "duplicate_cidrs_removed": duplicate_count,
        "invalid_entries": len(invalid),
        "normalized_cidrs": len(normalized),
        "cidrs_aggregated": (
            len(networks) - len(normalized)
        ),
        "batch_count": batch_count,
        "batch_size": batch_size,
        "source_prefix_distribution": dict(
            sorted(
                prefix_counts.items(),
                key=lambda item: int(item[0])
            )
        ),
        "normalized_prefix_distribution": dict(
            sorted(
                normalized_prefix_counts.items(),
                key=lambda item: int(item[0])
            )
        ),
        "listed_address_count_including_overlaps": listed_addresses,
        "unique_covered_ipv4_address_count": unique_addresses,
        "overlap_or_containment_reduction": (
            listed_addresses - unique_addresses
        ),
        "stage_times": stage_times,
        "processing_elapsed_seconds": round(
            time.monotonic() - started,
            3
        )
    }

    atomic_write_json(
        output_dir / "summary.json",
        summary
    )

    if logger:
        logger.info(
            "Source CIDRs: %s",
            len(networks)
        )

        logger.info(
            "Normalized CIDRs: %s",
            len(normalized)
        )

        logger.info(
            "Aggregated CIDRs: %s",
            len(networks) - len(normalized)
        )

        logger.info(
            "Unique IPv4 addresses: %s",
            unique_addresses
        )

        logger.info(
            "Batches created: %s",
            batch_count
        )

        logger.info(
            "Invalid entries: %s",
            len(invalid)
        )

        logger.info(
            "CIDR processing completed in %s seconds",
            summary["processing_elapsed_seconds"]
        )

    return summary
