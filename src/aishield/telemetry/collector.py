"""Thread-safe 1-second sliding-window telemetry collector and NIC reader."""

from __future__ import annotations

from pathlib import Path


def read_proc_net_dev(
    proc_path: Path = Path("/proc/net/dev"),
    interface: str | None = None,
) -> tuple[int, int] | None:
    """Read cumulative RX (bytes, packets) from /proc/net/dev.

    Returns ``None`` if the file does not exist (e.g. on Windows) or if a
    requested interface is not present. When ``interface`` is ``None``, all
    non-loopback interfaces are summed.
    """
    try:
        lines = proc_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None

    total_bytes = 0
    total_packets = 0
    matched = False

    for line in lines[2:]:
        if ":" not in line:
            continue
        iface_part, stats_part = line.split(":", 1)
        iface_name = iface_part.strip()
        if interface is not None:
            if iface_name != interface:
                continue
        elif iface_name == "lo":
            continue

        fields = stats_part.split()
        if len(fields) < 2:
            continue
        try:
            rx_bytes = int(fields[0])
            rx_packets = int(fields[1])
        except ValueError:
            continue

        total_bytes += rx_bytes
        total_packets += rx_packets
        matched = True

    return (total_bytes, total_packets) if matched else None
