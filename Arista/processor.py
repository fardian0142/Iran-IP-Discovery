
import ipaddress
import json
import os
from collections import Counter
from pathlib import Path
import shutil


class ProcessingError(Exception):
    pass


def parse_network(raw_line, line_number, allow_single_ipv4, max_prefix_length):
    value = raw_line.split("#", 1)[0].strip()

    if not value:
        return None

    try:
        if "/" not in value:
            if not allow_single_ipv4:
                raise ValueError("Single IP entries are disabled")

            address = ipaddress.ip_address(value)

            if address.version != 4:
                raise ValueError("Only IPv4 is supported")

            return ipaddress.ip_network(f"{address}/32")

        network = ipaddress.ip_network(value, strict=False)

        if network.version != 4:
            raise ValueError("Only IPv4 networks are supported")

        if network.prefixlen > max_prefix_length:
            raise ValueError(
                f"Prefix /{network.prefixlen} exceeds maximum /{max_prefix_length}"
            )

        return network

    except ValueError as exc:
        raise ProcessingError(
            f"Line {line_number}: {exc}; value={value!r}"
        ) from exc


def atomic_write_lines(path, lines):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary = path.with_suffix(path.suffix + ".tmp")

    with open(temporary, "w", encoding="utf-8", newline="\n") as file:
        for line in lines:
            file.write(f"{line}\n")

        file.flush()
        os.fsync(file.fileno())

    os.replace(temporary, path)


def atomic_write_json(path, data):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")

    with open(temporary, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())

    os.replace(temporary, path)


def save_source(source_file, output_dir):
    source_dir = output_dir / "cidrs"
    source_dir.mkdir(parents=True, exist_ok=True)

    destination = source_dir / "source_cidrs.txt"
    temporary = destination.with_suffix(".txt.tmp")

    shutil.copyfile(source_file, temporary)
    os.replace(temporary, destination)

    return destination


def create_batches(networks, batch_dir, batch_size):
    batch_dir.mkdir(parents=True, exist_ok=True)

    for old_file in batch_dir.glob("batch_*.txt"):
        old_file.unlink()

    batch_count = 0

    for start in range(0, len(networks), batch_size):
        batch_count += 1

        chunk = networks[start:start + batch_size]

        atomic_write_lines(
            batch_dir / f"batch_{batch_count:05d}.txt",
            (str(network) for network in chunk)
        )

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
    if batch_size < 1:
        raise ValueError("batch_size must be greater than zero")

    output_dir = Path(output_dir)
    cidrs_dir = output_dir / "cidrs"
    batch_dir = output_dir / "batches"

    output_dir.mkdir(parents=True, exist_ok=True)

    save_source(Path(source_file), output_dir)

    networks = []
    seen = set()
    invalid = []

    prefix_counts = Counter()

    input_lines = 0
    blank_lines = 0
    duplicate_count = 0

    with open(
        source_file,
        "r",
        encoding="utf-8-sig",
        errors="replace"
    ) as file:

        for line_number, raw_line in enumerate(file, start=1):
            input_lines += 1

            if not raw_line.split("#", 1)[0].strip():
                blank_lines += 1
                continue

            try:
                network = parse_network(
                    raw_line,
                    line_number,
                    allow_single_ipv4,
                    max_prefix_length
                )

            except ProcessingError as exc:
                invalid.append(str(exc))
                continue

            canonical = str(network)

            if canonical in seen:
                duplicate_count += 1
                continue

            seen.add(canonical)
            networks.append(network)

            prefix_counts[str(network.prefixlen)] += 1

            if logger and input_lines % 10000 == 0:
                logger.info(
                    "Read %s lines | Unique CIDRs: %s | Invalid: %s",
                    input_lines,
                    len(networks),
                    len(invalid)
                )

    if not networks:
        raise ProcessingError(
            "No valid IPv4 CIDRs found. Empty output rejected."
        )

    listed_addresses = sum(
        network.num_addresses for network in networks
    )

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
        network.num_addresses for network in normalized
    )

    atomic_write_lines(
        cidrs_dir / "normalized_cidrs.txt",
        (str(network) for network in normalized)
    )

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

    atomic_write_lines(
        output_dir / "invalid_entries.txt",
        invalid
    )

    normalized_prefix_counts = Counter(
        str(network.prefixlen) for network in normalized
    )

    summary = {
        "input_lines": input_lines,
        "blank_or_comment_lines": blank_lines,
        "valid_unique_source_cidrs": len(networks),
        "duplicate_cidrs_removed": duplicate_count,
        "invalid_entries": len(invalid),
        "normalized_cidrs": len(normalized),
        "cidrs_aggregated": len(networks) - len(normalized),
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
        )
    }

    atomic_write_json(
        output_dir / "summary.json",
        summary
    )

    if logger:
        logger.info("Source CIDRs: %s", len(networks))
        logger.info("Normalized CIDRs: %s", len(normalized))
        logger.info("Aggregated CIDRs: %s", len(networks) - len(normalized))
        logger.info("Unique IPv4 addresses: %s", unique_addresses)
        logger.info("Batches created: %s", batch_count)
        logger.info("Invalid entries: %s", len(invalid))

    return summary
