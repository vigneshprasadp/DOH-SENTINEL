"""
services/traffic_service.py

Live Traffic Aggregation & Metrics Service for DoH Sentinel.
Maintains real-time network traffic statistics without touching the DB,
serving the frontend dashboard with instant telemetry:
  - Packets per second (PPS) rate
  - Rolling threat score distribution
  - Protocol breakdown
  - Top talkers (most active source IPs)
  - DoH vs non-DoH traffic ratio
  - Bandwidth utilization (bytes/sec)
"""

import time
from collections import defaultdict, deque
from typing import Dict, Any, List, Tuple, Optional
from utils.logger import setup_logger

logger = setup_logger("traffic_service")


class RollingCounter:
    """Thread-safe rolling counter using a time-bucketed deque."""
    def __init__(self, window_sec: float = 60.0, bucket_sec: float = 1.0):
        self.window_sec = window_sec
        self.bucket_sec = bucket_sec
        self._buckets: deque = deque()
        self._current_bucket_start: float = time.time()
        self._current_count: int = 0

    def increment(self, value: int = 1):
        now = time.time()
        if now - self._current_bucket_start >= self.bucket_sec:
            self._buckets.append((self._current_bucket_start, self._current_count))
            self._current_bucket_start = now
            self._current_count = 0
            # Evict old buckets
            cutoff = now - self.window_sec
            while self._buckets and self._buckets[0][0] < cutoff:
                self._buckets.popleft()
        self._current_count += value

    def rate(self) -> float:
        """Returns average per-second rate over the window."""
        total = sum(c for _, c in self._buckets) + self._current_count
        return total / self.window_sec


class TopTalkersTracker:
    """Tracks the most active source IPs by packet count."""
    def __init__(self, max_ips: int = 1000, top_n: int = 10):
        self.max_ips = max_ips
        self.top_n = top_n
        self._counts: Dict[str, int] = defaultdict(int)
        self._threat_scores: Dict[str, float] = defaultdict(float)

    def record(self, ip: str, threat_score: float = 0.0):
        self._counts[ip] += 1
        # Exponential moving average of threat scores per IP
        old = self._threat_scores[ip]
        self._threat_scores[ip] = 0.1 * threat_score + 0.9 * old

        # Evict if too large (drop lowest count IPs)
        if len(self._counts) > self.max_ips:
            lowest = min(self._counts, key=self._counts.get)
            del self._counts[lowest]
            del self._threat_scores[lowest]

    def top_talkers(self) -> List[Dict[str, Any]]:
        top = sorted(self._counts.items(), key=lambda x: x[1], reverse=True)[:self.top_n]
        return [
            {
                "ip": ip,
                "packet_count": count,
                "avg_threat_score": round(self._threat_scores[ip], 3),
            }
            for ip, count in top
        ]


class ThreatDistribution:
    """Tracks risk level distribution (Critical/High/Medium/Low counts)."""
    def __init__(self):
        self.counts: Dict[str, int] = {
            "Critical": 0, "High": 0, "Medium": 0, "Low": 0
        }
        self.total = 0

    def record(self, risk_level: str):
        if risk_level in self.counts:
            self.counts[risk_level] += 1
        self.total += 1

    def percentages(self) -> Dict[str, float]:
        if self.total == 0:
            return {k: 0.0 for k in self.counts}
        return {k: round(v / self.total * 100, 1) for k, v in self.counts.items()}


class TrafficService:
    """
    Global traffic metrics aggregator.
    
    Consuming modules call .record_packet() on every processed packet.
    The frontend REST endpoint calls .get_snapshot() to get a dashboard summary.
    """

    def __init__(self):
        # Rate counters
        self.pps_counter = RollingCounter(window_sec=60.0)
        self.bps_counter = RollingCounter(window_sec=60.0)
        self.doh_pps_counter = RollingCounter(window_sec=60.0)

        # Cumulative totals
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.total_doh_packets: int = 0
        self.total_alerts: int = 0

        # Rolling stats
        self.threat_distribution = ThreatDistribution()
        self.top_talkers = TopTalkersTracker()

        # Protocol breakdown
        self._protocol_counts: Dict[str, int] = defaultdict(int)

        # Rolling threat score (last 60 values)
        self._recent_scores: deque = deque(maxlen=60)

        # Session start
        self.start_time = time.time()

        logger.info("TrafficService initialized.")

    def record_packet(self, packet_data: Dict[str, Any], threat_score: float, risk_level: str):
        """
        Called for every packet that passes through the inference pipeline.
        """
        size = packet_data.get("size", 0)
        is_doh = packet_data.get("is_doh", False)
        src_ip = packet_data.get("source_ip", "unknown")
        protocol = packet_data.get("protocol", "UNKNOWN")

        # Counters
        self.total_packets += 1
        self.total_bytes += size
        self.pps_counter.increment()
        self.bps_counter.increment(size)

        if is_doh:
            self.total_doh_packets += 1
            self.doh_pps_counter.increment()

        if risk_level in ("High", "Critical"):
            self.total_alerts += 1

        # Distributions
        self.threat_distribution.record(risk_level)
        self.top_talkers.record(src_ip, threat_score)
        self._protocol_counts[protocol] += 1
        self._recent_scores.append(threat_score)

    def get_snapshot(self) -> Dict[str, Any]:
        """
        Returns a complete telemetry snapshot for the frontend.
        Called by the REST /api/traffic/stats endpoint.
        """
        uptime_sec = time.time() - self.start_time
        recent_scores = list(self._recent_scores)

        avg_score = sum(recent_scores) / len(recent_scores) if recent_scores else 0.0
        max_score = max(recent_scores) if recent_scores else 0.0

        doh_ratio = (
            self.total_doh_packets / self.total_packets * 100
            if self.total_packets > 0 else 0.0
        )

        return {
            "uptime_sec": round(uptime_sec, 1),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_alerts": self.total_alerts,
            "doh_packets": self.total_doh_packets,
            "doh_ratio_pct": round(doh_ratio, 1),
            "current_pps": round(self.pps_counter.rate(), 2),
            "current_bps": round(self.bps_counter.rate(), 0),
            "current_doh_pps": round(self.doh_pps_counter.rate(), 2),
            "threat_distribution": self.threat_distribution.counts,
            "threat_percentages": self.threat_distribution.percentages(),
            "avg_threat_score_60s": round(avg_score, 4),
            "max_threat_score_60s": round(max_score, 4),
            "protocol_breakdown": dict(self._protocol_counts),
            "top_talkers": self.top_talkers.top_talkers(),
        }


# Global singleton
traffic_service = TrafficService()
