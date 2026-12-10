
import ipaddress
import random


def sample_ips(normalized_cidrs_file, max_ips=10000, logger=None):
    if not isinstance(max_ips, int) or isinstance(max_ips, bool) or max_ips < 1:
        raise ValueError("max_ips must be greater than zero")

    networks = []

    with open(normalized_cidrs_file, "r", encoding="utf-8") as file:
        for line in file:
            value = line.strip()

            if not value:
                continue

            try:
                network = ipaddress.ip_network(value, strict=True)
            except ValueError:
                continue

            if network.version != 4:
                continue

            usable = (
                network.num_addresses
                if network.prefixlen >= 31
                else network.num_addresses - 2
            )

            if usable > 0:
                networks.append((network, usable))

    if not networks:
        if logger:
            logger.warning("No usable IPv4 networks found")
        return []

    rng = random.SystemRandom()
    rng.shuffle(networks)

    total_available = sum(capacity for _, capacity in networks)
    target = min(max_ips, total_available)

    quotas = [0] * len(networks)
    remaining = target

    while remaining > 0:
        active = [
            index
            for index, (_, capacity) in enumerate(networks)
            if quotas[index] < capacity
        ]

        if not active:
            break

        rng.shuffle(active)
        share = max(1, (remaining + len(active) - 1) // len(active))
        allocated = 0

        for index in active:
            capacity = networks[index][1] - quotas[index]
            amount = min(share, capacity, remaining - allocated)

            if amount <= 0:
                continue

            quotas[index] += amount
            allocated += amount

            if allocated >= remaining:
                break

        if allocated == 0:
            break

        remaining -= allocated

    selected = []

    for (network, usable), quota in zip(networks, quotas):
        if quota <= 0:
            continue

        offsets = rng.sample(range(usable), quota)

        if network.prefixlen >= 31:
            addresses = (
                network.network_address + offset
                for offset in offsets
            )
        else:
            addresses = (
                network.network_address + offset + 1
                for offset in offsets
            )

        selected.extend(str(address) for address in addresses)

    rng.shuffle(selected)
    selected = selected[:target]

    if logger:
        logger.info(
            "Sampling completed | Networks: %s | Available IPs: %s | Selected: %s",
            len(networks),
            total_available,
            len(selected)
        )

    return selected
