import ipaddress
import json
import os
from collections import Counter
from pathlib import Path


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
                raise ValueError("Only IPv4 entries are supported")
            return ipaddress.ip_network(f"{address}/32", strict=False)
        network = ipaddress.ip_network(value, strict=False)
        if network.version != 4:
            raise ValueError("Only IPv4 networks are supported")
        if network.prefixlen > max_prefix_length:
            raise ValueError(f"Prefix /{network.prefixlen} exceeds configured maximum /{max_prefix_length}")
        return network
    except ValueError as exc:
        raise ProcessingError(f"Line {line_number}: {exc}; value={value!r}") from exc


def write_json_atomic(path, payload):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def process_cidrs(source_file, output_dir, batch_size=5000,
                  allow_single_ipv4=True, max_prefix_length=32,
                  keep_batch_files=True, logger=None):
    if batch_size < 1:
        raise ValueError("batch_size must be greater than zero")

    output_dir = Path(output_dir)
    batches_dir = output_dir / "batches"
    output_dir.mkdir(parents=True, exist_ok=True)
    if batches_dir.exists():
        for old_file in batches_dir.glob("batch_*.txt"):
            old_file.unlink()
    batches_dir.mkdir(parents=True, exist_ok=True)

    normalized_path = output_dir / "normalized_cidrs.txt"
    temporary_path = output_dir / "normalized_cidrs.txt.tmp"
    seen = set()
    networks = []
    invalid = []
    prefix_counts = Counter()
    input_lines = blank_lines = duplicate_count = batch_number = 0
    batch_items = []

    with open(source_file, "r", encoding="utf-8-sig", errors="replace") as source:
        for line_number, raw_line in enumerate(source, start=1):
            input_lines += 1
            if not raw_line.split("#", 1)[0].strip():
                blank_lines += 1
                continue
            try:
                network = parse_network(raw_line, line_number, allow_single_ipv4, max_prefix_length)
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
            batch_items.append(canonical)

            if len(batch_items) >= batch_size:
                batch_number += 1
                (batches_dir / f"batch_{batch_number:05d}.txt").write_text(
                    "\n".join(batch_items) + "\n", encoding="utf-8")
                batch_items.clear()

            if logger and input_lines % 10000 == 0:
                logger.info("Read %s lines; unique CIDRs=%s; invalid=%s",
                            input_lines, len(networks), len(invalid))

    if batch_items:
        batch_number += 1
        (batches_dir / f"batch_{batch_number:05d}.txt").write_text(
            "\n".join(batch_items) + "\n", encoding="utf-8")

    if not networks:
        raise ProcessingError("No valid IPv4 CIDR entries were found; refusing to publish empty output")

    with open(temporary_path, "w", encoding="utf-8", newline="\n") as normalized:
        for network in networks:
            normalized.write(f"{network}\n")
        normalized.flush()
        os.fsync(normalized.fileno())
    os.replace(temporary_path, normalized_path)

    collapsed = list(ipaddress.collapse_addresses(networks))
    listed_addresses = sum(network.num_addresses for network in networks)
    unique_addresses = sum(network.num_addresses for network in collapsed)

    summary = {
        "input_lines": input_lines,
        "blank_or_comment_lines": blank_lines,
        "valid_unique_cidrs": len(networks),
        "duplicate_cidrs_removed": duplicate_count,
        "invalid_entries": len(invalid),
        "batch_count": batch_number,
        "batch_size": batch_size,
        "prefix_distribution": dict(sorted(prefix_counts.items(), key=lambda item: int(item[0]))),
        "listed_address_count_including_overlaps": listed_addresses,
        "unique_covered_ipv4_address_count": unique_addresses,
        "overlap_or_containment_reduction": listed_addresses - unique_addresses
    }
    write_json_atomic(output_dir / "summary.json", summary)
    (output_dir / "invalid_entries.txt").write_text(
        "\n".join(invalid) + ("\n" if invalid else ""), encoding="utf-8")

    if not keep_batch_files:
        for path in batches_dir.glob("batch_*.txt"):
            path.unlink()
        batches_dir.rmdir()

    if logger:
        logger.info("Processing complete: %s unique CIDRs, %s batches, %s invalid entries",
                    len(networks), batch_number, len(invalid))
    return summary
