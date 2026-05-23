"""
core/response_engine.py

Autonomous AI Response Engine for DoH Sentinel.
Implements modular ResponsePolicy, IncidentStore, and ActionExecutor layers.
Maintains behavioral correlation to dynamically escalate threats.
Actions are simulated and broadcasted via WebSockets for the SOC dashboard.
"""

import time
import uuid
import asyncio
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Tuple

from utils.config import RESPONSE_MAPPING, ESCALATION_RULES
from core.websocket_manager import manager
from utils.logger import setup_logger
from sqlalchemy.exc import SQLAlchemyError
from db.database import AsyncSessionLocal
from db.models import IncidentModel

logger = setup_logger("response_engine")


class IncidentStore(ABC):
    """Abstract base class for incident storage to allow future DB integration."""
    @abstractmethod
    def save_incident(self, incident: Dict[str, Any]):
        pass

    @abstractmethod
    def get_recent_incidents(self, limit: int = 100) -> List[Dict[str, Any]]:
        pass


class AsyncSQLiteIncidentStore(IncidentStore):
    """
    Persistent SQLite storage using async SQLAlchemy Repository Pattern.
    Writes are dispatched as background tasks to prevent blocking the ML pipeline.
    """
    def __init__(self):
        # Memory buffer kept for fast synchronous queries if needed by UI
        self.max_size = 1000
        self.buffer: List[Dict[str, Any]] = []

    def save_incident(self, incident: Dict[str, Any]):
        """Non-blocking persistence wrapper."""
        # 1. Update memory buffer for fast access
        self.buffer.append(incident)
        if len(self.buffer) > self.max_size:
            self.buffer.pop(0)
            
        # 2. Dispatch async DB write
        asyncio.create_task(self._async_save(incident))
        
    async def _async_save(self, incident: Dict[str, Any]):
        """Executes the actual async DB write."""
        try:
            async with AsyncSessionLocal() as session:
                async with session.begin():
                    db_incident = IncidentModel(
                        id=incident["incident_id"],
                        packet_id=incident.get("packet_id"),
                        correlation_id=incident.get("correlation_id"),
                        timestamp=incident["timestamp"],
                        source_ip=incident.get("source_ip"),
                        destination_ip=incident.get("destination_ip"),
                        scenario_name=incident.get("scenario_name"),
                        attack_phase=incident.get("attack_phase"),
                        action_taken=incident["action_taken"],
                        severity=incident["severity"],
                        threat_score=incident.get("threat_score"),
                        ensemble_confidence=incident.get("confidence"),
                        processing_latency_ms=incident.get("response_latency_ms"),
                        threat_reason=incident.get("threat_reason"),
                        ai_decision_summary=incident.get("ai_decision_summary"),
                        detected_behavior_tags=incident.get("detected_behavior_tags"),
                        intel_tags=incident.get("intel_tags"),
                        simulation_mode=incident.get("simulation_mode", True)
                    )
                    session.add(db_incident)
                    # Automatically committed by session.begin() context
        except SQLAlchemyError as e:
            logger.error(f"Database write failed for incident {incident.get('incident_id')}: {e}")
        except Exception as e:
            logger.error(f"Unexpected error saving incident: {e}")

    def get_recent_incidents(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self.buffer[-limit:]


class ResponsePolicy:
    """Evaluates risk and determines the appropriate response action, handling escalation."""
    def __init__(self):
        # Memory for behavioral correlation: {source_ip: {"events": [timestamps], "severity_counts": {...}}}
        self.correlation_memory: Dict[str, Dict[str, Any]] = {}

    def _cleanup_memory(self, current_time: float):
        """Removes stale correlation data."""
        expired_ips = []
        timeout = ESCALATION_RULES["correlation_timeout_sec"]
        
        for ip, data in self.correlation_memory.items():
            # Keep only recent events
            data["events"] = [t for t in data["events"] if current_time - t["timestamp"] < timeout]
            if not data["events"]:
                expired_ips.append(ip)
                
        for ip in expired_ips:
            del self.correlation_memory[ip]

    def evaluate(self, threat_data: Dict[str, Any]) -> Tuple[str, str, int]:
        """
        Determines the action and tracks escalation.
        Returns (action_type, explanation, correlated_events_count).
        """
        current_time = time.time()
        self._cleanup_memory(current_time)
        
        src_ip = threat_data.get("source_ip", "unknown")
        base_risk = threat_data.get("risk_level", "Low")
        
        if src_ip not in self.correlation_memory:
            self.correlation_memory[src_ip] = {"events": [], "counts": {"Medium": 0, "High": 0, "Critical": 0}}
            
        mem = self.correlation_memory[src_ip]
        mem["events"].append({"timestamp": current_time, "risk": base_risk})
        
        if base_risk in mem["counts"]:
            mem["counts"][base_risk] += 1
            
        correlated_count = len(mem["events"])
        
        # Escalation Logic
        action = RESPONSE_MAPPING.get(base_risk, "monitor")
        explanation = f"Default policy mapping for {base_risk} threat."
        
        if base_risk == "Medium" and mem["counts"]["Medium"] >= ESCALATION_RULES["medium_to_high_count"]:
            action = RESPONSE_MAPPING["High"]
            explanation = "Escalated to High response due to repeated Medium threats from source."
            
        if (base_risk == "High" and mem["counts"]["High"] >= ESCALATION_RULES["high_to_quarantine_count"]) or \
           mem["counts"]["Critical"] > 0:
            action = "quarantine"
            explanation = "Escalated to Quarantine due to persistent high-severity threats or burst critical detections."
            
        return action, explanation, correlated_count


class ActionExecutor:
    """Simulates the execution of response actions and formats the result."""
    async def execute(self, action: str, threat_data: Dict[str, Any], explanation: str, correlated_count: int, latency_ms: float) -> Dict[str, Any]:
        incident_id = str(uuid.uuid4())
        
        # In a real environment, we'd call firewall APIs, OS commands, or DNS sinkholes here.
        # For Phase 1, we simulate execution and generate a rich incident record.
        
        incident = {
            "incident_id": incident_id,
            "packet_id": threat_data.get("packet_id", "unknown"),
            "timestamp": time.time(),
            "source_ip": threat_data.get("source_ip"),
            "destination_ip": threat_data.get("destination_ip"),
            "scenario_name": threat_data.get("scenario_name"),
            "attack_phase": threat_data.get("attack_phase"),
            "action_taken": action,
            "execution_status": "Simulated Success",
            "severity": threat_data.get("risk_level", "Low"),
            "threat_score": threat_data.get("threat_score"),
            "threat_reason": threat_data.get("detected_behavior_tags", "None"),
            "confidence": threat_data.get("ensemble_confidence", 0.0),
            "ai_decision_summary": explanation,
            "response_latency_ms": round(latency_ms, 2),
            "correlated_events_count": correlated_count,
            "mitigation_status": "enforced",
            "simulation_mode": True,
            "detected_behavior_tags": threat_data.get("detected_behavior_tags"),
            "intel_tags": str(threat_data.get("intel_tags", [])) # Ensure stringification
        }
        
        return incident


class ResponseEngine:
    def __init__(self):
        self.store: IncidentStore = AsyncSQLiteIncidentStore()
        self.policy = ResponsePolicy()
        self.executor = ActionExecutor()

    async def evaluate_threat(self, threat_data: Dict[str, Any]):
        """
        Main async entry point. Evaluates a threat payload, applies policy,
        executes the action, logs the incident, and broadcasts to the frontend.
        Designed to isolate failures gracefully.
        """
        start_time = time.perf_counter()
        
        try:
            # 1. Policy Selection & Escalation
            action, explanation, correlated_count = self.policy.evaluate(threat_data)
            
            # Optimization: Only process incidents requiring attention
            if action == "allow":
                return
                
            latency_ms = (time.perf_counter() - start_time) * 1000
            
            # 2. Action Execution (Simulated)
            incident = await self.executor.execute(action, threat_data, explanation, correlated_count, latency_ms)
            
            # 3. Incident Logging
            self.store.save_incident(incident)
            
            # 4. WebSocket Broadcasting
            await manager.broadcast("response_action", incident)
            
            # 5. Timeline Emitting for cinematic replays
            timeline_event = {
                "event_type": f"response_{action}",
                "timestamp": incident["timestamp"],
                "details": {
                    "incident_id": incident["incident_id"],
                    "action": action,
                    "reason": explanation
                }
            }
            await manager.broadcast("simulation_timeline", timeline_event)
            
            logger.info(f"Response Triggered: {action.upper()} on {threat_data.get('source_ip')} - {explanation}")
            
        except Exception as e:
            # Isolate failures so the inference pipeline is never disrupted
            logger.error(f"ResponseEngine encountered a degraded state: {e}")

# Global instance
response_engine = ResponseEngine()
