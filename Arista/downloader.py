import os
import time
from pathlib import Path

import requests


def download_source(
    url,
    destination,
    timeout=30,
    retries=4,
    backoff=2,
    logger=None
):
    if not isinstance(retries, int) or retries < 1:
        raise ValueError("retries must be a positive integer")

    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    if backoff < 0:
        raise ValueError("backoff cannot be negative")

    destination = Path(destination)
    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = destination.with_suffix(
        destination.suffix + ".part"
    )

    last_error = None

    for attempt in range(1, retries + 1):
        try:
            if logger:
                logger.info(
                    "Downloading source (attempt %s/%s): %s",
                    attempt,
                    retries,
                    url
                )

            with requests.get(
                url,
                timeout=timeout,
                stream=True,
                headers={
                    "User-Agent": "iran-ip-discovery/1.0"
                }
            ) as response:

                response.raise_for_status()

                content_type = response.headers.get(
                    "Content-Type",
                    ""
                ).lower()

                if content_type.startswith("text/html"):
                    raise ValueError(
                        "Source returned HTML instead of a CIDR text file"
                    )

                total_bytes = 0

                with open(temporary, "wb") as output:
                    for chunk in response.iter_content(
                        chunk_size=65536
                    ):
                        if not chunk:
                            continue

                        output.write(chunk)
                        total_bytes += len(chunk)

                    output.flush()
                    os.fsync(output.fileno())

            if total_bytes == 0:
                raise ValueError(
                    "Downloaded source is empty"
                )

            os.replace(
                temporary,
                destination
            )

            if logger:
                logger.info(
                    "Download complete: %s bytes",
                    total_bytes
                )

            return total_bytes

        except Exception as exc:
            last_error = exc
            temporary.unlink(missing_ok=True)

            if logger:
                logger.warning(
                    "Download attempt %s failed: %s",
                    attempt,
                    exc
                )

            if attempt < retries:
                time.sleep(
                    backoff * (2 ** (attempt - 1))
                )

    raise RuntimeError(
        f"Unable to download source after {retries} attempts: {last_error}"
    )
