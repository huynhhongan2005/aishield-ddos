"""Thread-safe 1-second sliding-window telemetry collector and NIC reader."""

from __future__ import annotations

import math
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from aishield.telemetry.schemas import (
    AppTelemetry,
    ClientProbeReport,
    NetworkTelemetry,
    SourceStat,
    TelemetrySnapshot,
)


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


@dataclass(slots=True, frozen=True)
class _TrafficEvent:
    ts: float
    protocol: Literal["http", "udp"]
    src_ip: str
    byte_count: int
    status_code: int | None = None
    latency_ms: float | None = None


class TelemetryCollector:
    """Thread-safe 1-second sliding-window collector for split network/app telemetry."""

    def __init__(
        self,
        window_seconds: float = 1.0,
        sub_window_ms: int = 100,
        top_sources_limit: int = 10,
        proc_net_dev_path: Path | None = Path("/proc/net/dev"),
        interface: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if sub_window_ms <= 0:
            raise ValueError("sub_window_ms must be positive")
        if top_sources_limit <= 0:
            raise ValueError("top_sources_limit must be positive")

        self.window_seconds = window_seconds
        self.sub_window_ms = sub_window_ms
        self.top_sources_limit = top_sources_limit
        self.proc_net_dev_path = proc_net_dev_path
        self.interface = interface
        self._clock = clock

        self._lock = threading.Lock()
        self._events: deque[_TrafficEvent] = deque()
        self._active_connections = 0
        self._client_probe: ClientProbeReport | None = None
        self._last_nic_sample: tuple[float, int, int] | None = None

    def record_http(
        self,
        src_ip: str,
        byte_count: int,
        status_code: int,
        latency_ms: float,
    ) -> None:
        """Record an application-facing HTTP request inside the sliding window."""
        with self._lock:
            now = self._clock()
            event = _TrafficEvent(
                ts=now,
                protocol="http",
                src_ip=src_ip,
                byte_count=max(0, byte_count),
                status_code=status_code,
                latency_ms=max(0.0, latency_ms),
            )
            self._events.append(event)
            self._evict_expired(now)

    def record_udp(self, src_ip: str, byte_count: int) -> None:
        """Record a UDP datagram received by the target service."""
        with self._lock:
            now = self._clock()
            event = _TrafficEvent(
                ts=now,
                protocol="udp",
                src_ip=src_ip,
                byte_count=max(0, byte_count),
            )
            self._events.append(event)
            self._evict_expired(now)

    def increment_connections(self) -> None:
        """Increment the active HTTP connection gauge."""
        with self._lock:
            self._active_connections += 1

    def decrement_connections(self) -> None:
        """Decrement the active HTTP connection gauge without going below zero."""
        with self._lock:
            if self._active_connections > 0:
                self._active_connections -= 1

    def record_client_probe(self, report: ClientProbeReport) -> None:
        """Store the latest legitimate client probe health report."""
        with self._lock:
            self._client_probe = report

    def snapshot(self) -> TelemetrySnapshot:
        """Compute a consistent point-in-time TelemetrySnapshot."""
        with self._lock:
            now = self._clock()
            self._evict_expired(now)
            events = list(self._events)
            active_connections = self._active_connections
            client_probe = self._client_probe
            nic_rates = self._sample_nic_rates(now)

        total_events = len(events)
        http_count = 0
        udp_count = 0
        event_bytes = 0
        src_counts: Counter[str] = Counter()
        status_counts: Counter[str] = Counter()
        latency_sum = 0.0
        latency_count = 0

        sub_window_sec = self.sub_window_ms / 1000.0
        num_buckets = max(1, math.ceil(self.window_seconds / sub_window_sec))
        window_start = now - self.window_seconds
        bucket_counts = [0] * num_buckets

        for ev in events:
            event_bytes += ev.byte_count
            src_counts[ev.src_ip] += 1
            if ev.protocol == "http":
                http_count += 1
                if ev.status_code is not None:
                    status_counts[str(ev.status_code)] += 1
                if ev.latency_ms is not None:
                    latency_sum += ev.latency_ms
                    latency_count += 1
            else:
                udp_count += 1

            bucket_idx = int((ev.ts - window_start) / sub_window_sec)
            bucket_idx = min(max(bucket_idx, 0), num_buckets - 1)
            bucket_counts[bucket_idx] += 1

        http_rps = http_count / self.window_seconds
        udp_pps = udp_count / self.window_seconds

        if nic_rates is not None:
            bytes_per_sec, rx_packets_per_sec = nic_rates
        else:
            bytes_per_sec = event_bytes / self.window_seconds
            rx_packets_per_sec = total_events / self.window_seconds

        if total_events == 0:
            src_ip_entropy_norm = 0.0
            top_ip_share = 0.0
            burst_ratio = 0.0
            top_sources: list[SourceStat] = []
        else:
            unique_ips = len(src_counts)
            if unique_ips <= 1:
                src_ip_entropy_norm = 0.0
            else:
                entropy = 0.0
                for count in src_counts.values():
                    prob = count / total_events
                    entropy -= prob * math.log2(prob)
                src_ip_entropy_norm = min(1.0, entropy / math.log2(unique_ips))

            sorted_sources = sorted(src_counts.items(), key=lambda item: (-item[1], item[0]))
            top_ip_share = sorted_sources[0][1] / total_events
            top_sources = [
                SourceStat(ip=ip, packets=count, share=count / total_events)
                for ip, count in sorted_sources[: self.top_sources_limit]
            ]

            avg_rate = total_events / self.window_seconds
            peak_bucket_rate = max(bucket_counts) / sub_window_sec
            burst_ratio = peak_bucket_rate / avg_rate if avg_rate > 0.0 else 0.0

        avg_latency_ms = (latency_sum / latency_count) if latency_count > 0 else 0.0

        return TelemetrySnapshot(
            timestamp=datetime.now(UTC),
            network=NetworkTelemetry(
                http_rps=http_rps,
                udp_pps=udp_pps,
                bytes_per_sec=bytes_per_sec,
                rx_packets_per_sec=rx_packets_per_sec,
                src_ip_entropy_norm=src_ip_entropy_norm,
                top_ip_share=top_ip_share,
                burst_ratio=burst_ratio,
                top_sources=top_sources,
            ),
            app=AppTelemetry(
                active_connections=active_connections,
                status_counts=dict(sorted(status_counts.items())),
                avg_latency_ms=avg_latency_ms,
            ),
            client_probe=client_probe,
        )

    def _evict_expired(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._events and self._events[0].ts < cutoff:
            self._events.popleft()

    def _sample_nic_rates(self, now: float) -> tuple[float, float] | None:
        if self.proc_net_dev_path is None:
            return None
        reading = read_proc_net_dev(self.proc_net_dev_path, interface=self.interface)
        if reading is None:
            return None

        rx_bytes, rx_packets = reading
        prev = self._last_nic_sample
        self._last_nic_sample = (now, rx_bytes, rx_packets)
        if prev is None:
            return None

        prev_ts, prev_bytes, prev_packets = prev
        dt = now - prev_ts
        if dt <= 0.0 or rx_bytes < prev_bytes or rx_packets < prev_packets:
            return None

        return ((rx_bytes - prev_bytes) / dt, (rx_packets - prev_packets) / dt)
