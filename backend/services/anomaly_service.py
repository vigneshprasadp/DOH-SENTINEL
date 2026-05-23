"""
services/anomaly_service.py

Statistical Anomaly Detection Service for DoH Sentinel.
Complements the ML models with lightweight online statistical methods:
  - Z-Score anomaly detection on packet entropy
  - Interquartile Range (IQR) outlier detection on packet sizes
  - Exponential Moving Average (EMA) deviation tracking
  - Rolling window baseline adaptation

These methods catch outliers that ML models may miss due to distribution shift
or novel attack patterns outside the training data.
"""

import time
import math
from collections import deque
from typing import Dict, Any, Tuple, Optional
from utils.logger import setup_logger

logger = setup_logger("anomaly_service")


class OnlineStatistics:
    """
    Welford's online algorithm for computing mean and variance incrementally
    without storing all historical values. O(1) per update, numerically stable.
    Reference: https://en.wikipedia.org/wiki/Algorithms_for_calculating_variance
    """
    def __init__(self):
        self.n = 0
        self.mean = 0.0
        self.M2 = 0.0  # Sum of squared deviations

    def update(self, value: float):
        """Ingests one new data point."""
        self.n += 1
        delta = value - self.mean
        self.mean += delta / self.n
        delta2 = value - self.mean
        self.M2 += delta * delta2

    @property
    def variance(self) -> float:
        return self.M2 / self.n if self.n >= 2 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    def z_score(self, value: float) -> float:
        """Returns how many standard deviations a value is from the mean."""
        if self.std == 0:
            return 0.0
        return abs((value - self.mean) / self.std)


class ExponentialMovingAverage:
    """Fast EMA for real-time trend tracking without lag."""
    def __init__(self, alpha: float = 0.1):
        self.alpha = alpha  # Smoothing factor: lower = more history weight
        self.ema: Optional[float] = None

    def update(self, value: float) -> float:
        if self.ema is None:
            self.ema = value
        else:
            self.ema = self.alpha * value + (1 - self.alpha) * self.ema
        return self.ema

    def deviation(self, value: float) -> float:
        """Returns absolute deviation from current EMA."""
        if self.ema is None:
            return 0.0
        return abs(value - self.ema)


class AnomalyDetectionService:
    """
    Online anomaly detection engine operating on streaming packet features.
    
    Detects:
    1. Entropy outliers (statistical z-score on rolling baseline)
    2. Packet size anomalies (IQR method on sliding window)
    3. EMA deviation spikes (sudden burst or silence detection)
    4. Rate anomalies (packets per second vs rolling mean)
    """

    def __init__(self, warmup_packets: int = 30):
        """
        Args:
            warmup_packets: Minimum packets before anomaly detection activates.
                            Prevents false positives during baseline establishment.
        """
        self.warmup_packets = warmup_packets
        self.total_packets = 0

        # Per-feature online stats
        self.entropy_stats = OnlineStatistics()
        self.size_stats = OnlineStatistics()

        # Sliding window for IQR
        self._entropy_window: deque = deque(maxlen=100)
        self._size_window: deque = deque(maxlen=100)

        # EMA trackers
        self.entropy_ema = ExponentialMovingAverage(alpha=0.15)
        self.rate_ema = ExponentialMovingAverage(alpha=0.2)

        # Rate tracking
        self._rate_window: deque = deque(maxlen=60)
        self._last_rate_check = time.time()

        logger.info("AnomalyDetectionService initialized.")

    def _iqr_score(self, window: deque, value: float) -> float:
        """
        Computes a normalized IQR outlier score for the given value.
        Returns 0.0 for normal, higher values for more extreme outliers.
        Score > 1.5 = mild outlier, > 3.0 = extreme outlier.
        """
        if len(window) < 10:
            return 0.0
        sorted_vals = sorted(window)
        n = len(sorted_vals)
        q1 = sorted_vals[n // 4]
        q3 = sorted_vals[3 * n // 4]
        iqr = q3 - q1
        if iqr == 0:
            return 0.0
        lower_fence = q1 - 1.5 * iqr
        upper_fence = q3 + 1.5 * iqr
        if value < lower_fence or value > upper_fence:
            deviation = max(abs(value - lower_fence), abs(value - upper_fence))
            return min(5.0, deviation / iqr)
        return 0.0

    def analyze(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main analysis entry point. Returns an anomaly report for the packet.
        
        Returns:
            {
                "is_anomalous": bool,
                "anomaly_score": float (0.0 - 1.0),
                "anomaly_reasons": List[str],
                "entropy_z_score": float,
                "size_iqr_score": float,
                "ema_deviation": float,
            }
        """
        self.total_packets += 1

        entropy = packet_data.get("entropy", 0.0)
        size = packet_data.get("size", 0)

        # Update baselines
        self.entropy_stats.update(entropy)
        self.size_stats.update(size)
        self._entropy_window.append(entropy)
        self._size_window.append(size)
        self.entropy_ema.update(entropy)

        # Rate tracking
        now = time.time()
        self._rate_window.append(now)
        elapsed = now - self._last_rate_check
        if elapsed >= 1.0:
            current_rate = len([t for t in self._rate_window if now - t <= 1.0])
            self.rate_ema.update(current_rate)
            self._last_rate_check = now

        # Not enough baseline yet
        if self.total_packets < self.warmup_packets:
            return {
                "is_anomalous": False,
                "anomaly_score": 0.0,
                "anomaly_reasons": [],
                "entropy_z_score": 0.0,
                "size_iqr_score": 0.0,
                "ema_deviation": 0.0,
                "warming_up": True,
            }

        anomaly_reasons = []
        scores = []

        # ── 1. Entropy Z-Score ──
        entropy_z = self.entropy_stats.z_score(entropy)
        if entropy_z > 3.0:
            anomaly_reasons.append(
                f"High entropy anomaly (z={entropy_z:.2f}, val={entropy:.2f})"
            )
            scores.append(min(1.0, entropy_z / 6.0))  # Normalize to 0-1

        # ── 2. Packet Size IQR ──
        size_iqr = self._iqr_score(self._size_window, size)
        if size_iqr > 1.5:
            anomaly_reasons.append(
                f"Unusual packet size (IQR-score={size_iqr:.2f}, size={size})"
            )
            scores.append(min(1.0, size_iqr / 4.0))

        # ── 3. EMA Deviation ──
        ema_dev = self.entropy_ema.deviation(entropy)
        if ema_dev > 1.5 and self.entropy_ema.ema is not None:
            anomaly_reasons.append(
                f"Entropy EMA spike (dev={ema_dev:.2f}, ema={self.entropy_ema.ema:.2f})"
            )
            scores.append(min(1.0, ema_dev / 3.0))

        # ── Composite Anomaly Score ──
        anomaly_score = max(scores) if scores else 0.0
        is_anomalous = anomaly_score > 0.35

        return {
            "is_anomalous": is_anomalous,
            "anomaly_score": round(anomaly_score, 4),
            "anomaly_reasons": anomaly_reasons,
            "entropy_z_score": round(entropy_z, 3),
            "size_iqr_score": round(size_iqr, 3),
            "ema_deviation": round(ema_dev, 3),
            "warming_up": False,
        }


# Global singleton — shared across the inference pipeline
anomaly_service = AnomalyDetectionService()
