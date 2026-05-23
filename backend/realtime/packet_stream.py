"""
realtime/packet_stream.py

Packet Stream Pipeline for DoH Sentinel.
The central event bus that connects all backend subsystems:

  PacketSniffer / AttackSimulator
          │
          ▼
  PacketStreamPipeline.ingest()
          │
          ├─► AnomalyService.analyze()        (statistical outliers)
          ├─► DetectorEngine.process_packet() (ML inference + SHAP + response)
          ├─► ThreatCorrelationEngine.process() (campaign detection)
          ├─► TrafficService.record_packet()   (live metrics)
          └─► broadcast_anomaly() if anomalous

This centralizes packet routing and makes it trivial to add new processing stages.
"""

import asyncio
import time
from typing import Dict, Any

from services.anomaly_service import anomaly_service
from services.traffic_service import traffic_service
from realtime.broadcast import broadcast_anomaly
from utils.logger import setup_logger

logger = setup_logger("packet_stream")


class PacketStreamPipeline:
    """
    Central async pipeline for all packet events.
    
    Usage:
        # In attack_simulator.py or packet_sniffer.py:
        await packet_pipeline.ingest(packet_dict)
    """

    def __init__(self):
        self._packet_count = 0
        self._error_count = 0
        self._start_time = time.time()

    async def ingest(self, packet_data: Dict[str, Any]):
        """
        Main entry point. Routes a packet through the full processing pipeline.
        Each stage is isolated — failure in one does not block the others.
        """
        self._packet_count += 1

        # ── Stage 1: Statistical Anomaly Detection (fast, in-process) ──
        anomaly_result = None
        try:
            anomaly_result = anomaly_service.analyze(packet_data)
            if anomaly_result.get("is_anomalous") and not anomaly_result.get("warming_up"):
                asyncio.create_task(
                    broadcast_anomaly(
                        packet_id=packet_data.get("packet_id", "unknown"),
                        source_ip=packet_data.get("source_ip", "0.0.0.0"),
                        anomaly_score=anomaly_result["anomaly_score"],
                        reasons=anomaly_result["anomaly_reasons"],
                    )
                )
        except Exception as e:
            logger.error(f"AnomalyService error: {e}")

        # ── Stage 2: ML Inference + Response Engine ──
        try:
            # Import here to avoid circular imports at module load
            from core.detector import detector_engine
            await detector_engine.process_packet_async(packet_data)
        except Exception as e:
            self._error_count += 1
            logger.error(f"DetectorEngine error on packet {self._packet_count}: {e}")

        # ── Stage 3: Threat Correlation ──
        try:
            from core.threat_engine import threat_correlation_engine
            threat_score = 0.0  # Will be updated by detector; use 0 as default for correlation
            if anomaly_result:
                threat_score = anomaly_result.get("anomaly_score", 0.0)
            await threat_correlation_engine.process(packet_data, threat_score)
        except Exception as e:
            logger.error(f"ThreatEngine error: {e}")

        # ── Stage 4: Traffic Metrics ──
        try:
            # Use placeholder values since full result isn't available synchronously here
            risk_level = "Low"
            if anomaly_result and anomaly_result.get("is_anomalous"):
                risk_level = "Medium"
            traffic_service.record_packet(packet_data, 0.0, risk_level)
        except Exception as e:
            logger.error(f"TrafficService error: {e}")

    @property
    def stats(self) -> Dict[str, Any]:
        uptime = time.time() - self._start_time
        return {
            "total_ingested": self._packet_count,
            "error_count": self._error_count,
            "uptime_sec": round(uptime, 1),
            "ingestion_rate": round(self._packet_count / max(uptime, 1), 2),
        }


# Global pipeline singleton
packet_pipeline = PacketStreamPipeline()
