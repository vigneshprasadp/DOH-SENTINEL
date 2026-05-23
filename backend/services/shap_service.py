"""
services/shap_service.py

Dedicated async SHAP Explanation Service for DoH Sentinel.
Decouples SHAP computation from the real-time ML inference pipeline
to ensure latency-critical packet processing is never blocked.

Architecture:
  - Maintains an async task queue for SHAP work
  - Runs SHAP in a ThreadPoolExecutor (CPU-bound work)
  - Caches top features per risk level for the frontend
  - Broadcasts rich explanations via WebSocket
"""

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List, Optional, Tuple
from collections import deque

from core.websocket_manager import manager
from utils.logger import setup_logger

logger = setup_logger("shap_service")


class SHAPExplanation:
    """Value object for a completed SHAP explanation."""
    def __init__(
        self,
        packet_id: str,
        top_features: Dict[str, float],
        risk_level: str,
        explanation_text: str,
        latency_ms: float,
    ):
        self.packet_id = packet_id
        self.top_features = top_features
        self.risk_level = risk_level
        self.explanation_text = explanation_text
        self.latency_ms = latency_ms
        self.timestamp = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "packet_id": self.packet_id,
            "top_features": self.top_features,
            "risk_level": self.risk_level,
            "explanation_text": self.explanation_text,
            "latency_ms": self.latency_ms,
            "timestamp": self.timestamp,
        }


def _generate_human_readable_explanation(
    top_features: Dict[str, float],
    risk_level: str,
    threat_score: float
) -> str:
    """
    Converts raw SHAP feature contributions into a human-readable AI decision
    summary suitable for the SOC dashboard.
    """
    if not top_features:
        return f"AI classified this as {risk_level} risk (score: {threat_score:.0%}) based on ensemble consensus."

    top_feature_name, top_value = next(iter(top_features.items()))

    direction = "elevated" if top_value > 0 else "suppressed"
    clean_name = top_feature_name.replace("_", " ").title()

    parts = [f"AI flagged as {risk_level} ({threat_score:.0%} confidence)."]
    parts.append(f"Primary driver: {clean_name} was {direction} (SHAP={top_value:+.3f}).")

    if len(top_features) > 1:
        secondary = list(top_features.keys())[1].replace("_", " ").title()
        parts.append(f"Secondary: {secondary} contributed to classification.")

    if risk_level in ("High", "Critical"):
        parts.append("Autonomous response action triggered.")

    return " ".join(parts)


class AsyncSHAPService:
    """
    Asynchronous SHAP explanation service with queuing and caching.
    
    Design principles:
    - Non-blocking: all SHAP work is offloaded to ThreadPoolExecutor
    - Rate-limited: drops requests under extreme load to protect CPU
    - Cached: recent explanations stored for frontend polling
    - Selective: only processes Medium+ threats (Low risk not worth the CPU)
    """

    MAX_QUEUE_SIZE = 50        # Drop SHAP requests if queue is too deep
    CACHE_SIZE = 200           # Store last N explanations
    MAX_WORKERS = 2            # Thread pool size (SHAP is CPU-bound)

    def __init__(self):
        self._queue: asyncio.Queue = asyncio.Queue(maxsize=self.MAX_QUEUE_SIZE)
        self._cache: deque = deque(maxlen=self.CACHE_SIZE)
        self._executor = ThreadPoolExecutor(max_workers=self.MAX_WORKERS, thread_name_prefix="shap")
        self._worker_task: Optional[asyncio.Task] = None
        self._explainer = None
        self._feature_names: List[str] = []
        self._processed_count = 0
        self._dropped_count = 0
        logger.info("AsyncSHAPService initialized.")

    def initialize(self, explainer, feature_names: List[str]):
        """Called by DetectorEngine after models are loaded."""
        self._explainer = explainer
        self._feature_names = feature_names
        logger.info(f"SHAPService configured with {len(feature_names)} features.")

    def start(self):
        """Starts the background SHAP worker task."""
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(self._worker_loop())
            logger.info("SHAPService background worker started.")

    def stop(self):
        if self._worker_task:
            self._worker_task.cancel()

    async def request_explanation(
        self,
        packet_id: str,
        X,  # np.ndarray
        threat_score: float,
        risk_level: str,
    ):
        """
        Enqueues a SHAP explanation request. Non-blocking — drops if queue full.
        Should only be called for Medium+ risk levels.
        """
        if self._explainer is None:
            return

        if risk_level == "Low":
            return

        try:
            self._queue.put_nowait({
                "packet_id": packet_id,
                "X": X,
                "threat_score": threat_score,
                "risk_level": risk_level,
            })
        except asyncio.QueueFull:
            self._dropped_count += 1
            logger.debug(f"SHAPService queue full. Dropped explanation for {packet_id}.")

    async def _worker_loop(self):
        """Background consumer loop for the SHAP queue."""
        logger.info("SHAPService worker loop running.")
        while True:
            try:
                request = await self._queue.get()
                await self._process_request(request)
                self._queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"SHAPService worker error: {e}")

    async def _process_request(self, request: Dict[str, Any]):
        """Runs SHAP in ThreadPoolExecutor, formats result, and broadcasts."""
        start = time.perf_counter()
        packet_id = request["packet_id"]
        X = request["X"]
        threat_score = request["threat_score"]
        risk_level = request["risk_level"]

        try:
            loop = asyncio.get_running_loop()

            def _run_shap():
                import numpy as np
                shap_values = self._explainer.shap_values(X)
                if isinstance(shap_values, list):
                    sv = shap_values[1][0]  # class 1 (threat)
                else:
                    sv = shap_values[0] if shap_values.ndim > 1 else shap_values

                top_n = min(5, len(self._feature_names))
                top_indices = np.argsort(np.abs(sv))[-top_n:][::-1]
                return {
                    self._feature_names[i]: float(sv[i])
                    for i in top_indices
                    if i < len(self._feature_names)
                }

            top_features = await loop.run_in_executor(self._executor, _run_shap)

            latency_ms = (time.perf_counter() - start) * 1000
            explanation_text = _generate_human_readable_explanation(
                top_features, risk_level, threat_score
            )

            explanation = SHAPExplanation(
                packet_id=packet_id,
                top_features=top_features,
                risk_level=risk_level,
                explanation_text=explanation_text,
                latency_ms=round(latency_ms, 2),
            )
            self._cache.append(explanation)
            self._processed_count += 1

            await manager.broadcast("shap_explanation", explanation.to_dict())
            logger.debug(f"SHAP explanation broadcast for {packet_id} in {latency_ms:.1f}ms")

        except Exception as e:
            logger.error(f"SHAP computation failed for {packet_id}: {e}")

    def get_recent_explanations(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Returns most recent cached explanations (for REST endpoint)."""
        recent = list(self._cache)[-limit:]
        return [e.to_dict() for e in reversed(recent)]

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "queue_depth": self._queue.qsize(),
            "processed": self._processed_count,
            "dropped": self._dropped_count,
            "cached": len(self._cache),
        }


# Global singleton
shap_service = AsyncSHAPService()
