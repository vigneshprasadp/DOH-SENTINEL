"""
realtime/events.py

Centralized event type registry for DoH Sentinel.
Single source of truth for all WebSocket event types used across backend modules.
Prevents typos and enables IDE autocompletion across the event bus.
"""

from dataclasses import dataclass
from typing import ClassVar


class CyberEvent:
    """
    Namespace for all WebSocket event type strings.
    
    Frontend consumers listen for these exact type strings:
      useCyberStore.ts → websocket.ts → event router → store dispatch
    """

    # ── ML Inference Pipeline ──────────────────────────────────────────────
    AI_RESPONSE = "ai_response"
    """Emitted after ensemble ML inference. Contains threat score, risk level, SHAP."""

    SHAP_EXPLANATION = "shap_explanation"
    """Emitted asynchronously after SHAP computation completes."""

    # ── Autonomous Response Engine ─────────────────────────────────────────
    RESPONSE_ACTION = "response_action"
    """Emitted when AI response engine takes an action (block, quarantine, etc.)."""

    # ── Threat Correlation Engine ──────────────────────────────────────────
    EMERGING_THREAT = "emerging_threat_detected"
    """Emitted when ThreatCorrelationEngine detects a multi-packet campaign."""

    # ── Threat Intelligence Service ────────────────────────────────────────
    INTEL_UPDATE = "intel_update"
    """Emitted when a new IP reputation lookup completes with intel_match=True."""

    # ── Attack Simulation Engine ───────────────────────────────────────────
    SIMULATION_TIMELINE = "simulation_timeline"
    """Emitted for simulation lifecycle events (phase changes, completions)."""

    SIMULATION_STARTED = "scenario_started"
    SIMULATION_STOPPED = "scenario_completed"
    ATTACK_PHASE_CHANGED = "attack_phase_changed"
    EXFILTRATION_EVENT = "payload_exfiltration"

    # ── Anomaly Detection ──────────────────────────────────────────────────
    ANOMALY_DETECTED = "anomaly_detected"
    """Emitted when statistical anomaly score exceeds threshold."""

    # ── System Health ──────────────────────────────────────────────────────
    SYSTEM_HEARTBEAT = "system_heartbeat"
    """Emitted every 10 seconds with system health metrics."""

    TRAFFIC_STATS = "traffic_stats"
    """Emitted periodically with rolling traffic metrics for live dashboard."""

    # ── Connection Lifecycle ───────────────────────────────────────────────
    CLIENT_CONNECTED = "client_connected"
    CLIENT_DISCONNECTED = "client_disconnected"


@dataclass(frozen=True)
class EventSchema:
    """Documents the expected payload schema for each event type."""
    type: str
    description: str
    key_fields: tuple

    # Registry of all events
    REGISTRY: ClassVar[dict] = {}


# Register all schemas for documentation and validation
_EVENT_SCHEMAS = [
    EventSchema(
        type=CyberEvent.AI_RESPONSE,
        description="ML ensemble inference result for a single packet/flow",
        key_fields=("packet_id", "threat_score", "risk_level", "ensemble_confidence",
                    "individual_model_predictions", "shap_summary", "source_ip",
                    "detected_behavior_tags", "processing_latency_ms")
    ),
    EventSchema(
        type=CyberEvent.RESPONSE_ACTION,
        description="Autonomous AI response action taken against a threat",
        key_fields=("incident_id", "action_taken", "severity", "source_ip",
                    "ai_decision_summary", "threat_score", "timestamp")
    ),
    EventSchema(
        type=CyberEvent.EMERGING_THREAT,
        description="Multi-packet threat campaign detected by correlation engine",
        key_fields=("campaign_id", "source_ip", "detection_type", "description",
                    "severity", "profile_summary")
    ),
    EventSchema(
        type=CyberEvent.INTEL_UPDATE,
        description="Threat intelligence enrichment result for an IP",
        key_fields=("ip", "reputation", "event", "timestamp")
    ),
    EventSchema(
        type=CyberEvent.SIMULATION_TIMELINE,
        description="Attack simulation phase/lifecycle event",
        key_fields=("event_type", "timestamp", "details")
    ),
    EventSchema(
        type=CyberEvent.SHAP_EXPLANATION,
        description="SHAP feature importance for a classified packet",
        key_fields=("packet_id", "top_features", "risk_level", "explanation_text")
    ),
    EventSchema(
        type=CyberEvent.SYSTEM_HEARTBEAT,
        description="Periodic system health ping",
        key_fields=("timestamp", "active_connections", "uptime_sec", "packets_processed")
    ),
    EventSchema(
        type=CyberEvent.TRAFFIC_STATS,
        description="Rolling traffic metrics snapshot",
        key_fields=("total_packets", "current_pps", "doh_ratio_pct",
                    "threat_distribution", "top_talkers")
    ),
]

EventSchema.REGISTRY = {s.type: s for s in _EVENT_SCHEMAS}
