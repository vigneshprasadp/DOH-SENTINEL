"""
core/attack_simulator.py

DNS over HTTPS (DoH) Attack Simulation Engine.
Provides modular scenario orchestration, synthesizing realistic packet
dictionaries to feed directly into the ML inference engine.
"""

import asyncio
import time
import random
import uuid
import logging
from abc import ABC, abstractmethod
from typing import Dict, Any, AsyncGenerator, Optional

from core.detector import detector_engine
from core.websocket_manager import manager
from utils.logger import setup_logger

logger = setup_logger("attack_simulator")

# --- Interfaces ---

class ScenarioProvider(ABC):
    """Abstract base class for attack scenarios."""
    @abstractmethod
    async def generate_traffic(self, intensity: str) -> AsyncGenerator[Dict[str, Any], None]:
        """Yields synthesized packet dictionaries asynchronously."""
        pass

class ReplayProvider(ABC):
    """Abstract base class for future replay sources (PCAP, JSON, etc)."""
    @abstractmethod
    async def stream_replay(self) -> AsyncGenerator[Dict[str, Any], None]:
        pass

# --- Timeline Event Emitter ---

async def emit_timeline_event(event_type: str, details: Dict[str, Any]):
    """Broadcasts a timeline event for the cinematic frontend replay system."""
    payload = {
        "event_type": event_type,
        "timestamp": time.time(),
        "details": details
    }
    await manager.broadcast("simulation_timeline", payload)
    logger.info(f"Timeline Event: {event_type} - {details}")

# --- Scenarios ---

class BenignTrafficScenario(ScenarioProvider):
    async def generate_traffic(self, intensity: str) -> AsyncGenerator[Dict[str, Any], None]:
        """Simulates normal web browsing and cached DNS behavior."""
        rate = {"low": 0.15, "medium": 0.05, "high": 0.01}.get(intensity, 0.05)
        
        while True:
            # Standard HTTPS traffic
            packet = {
                "timestamp": time.time(),
                "source_ip": f"192.168.1.{random.randint(10, 50)}",
                "destination_ip": f"104.21.2.{random.randint(1, 100)}",
                "destination_port": 443,
                "protocol": "TCP",
                "size": random.randint(100, 1500),
                "entropy": random.uniform(3.0, 5.5), # Standard entropy
                "is_doh": False,
                "is_suspicious": False,
                "suspicion_reason": None,
                "source_type": "simulated",
                "behavioral_tags": ["benign", "browsing"]
            }
            yield packet
            
            # Occasional brief pause to simulate DNS caching
            if random.random() > 0.9:
                await asyncio.sleep(random.uniform(0.1, 0.3))
            else:
                await asyncio.sleep(rate)

class StealthModeScenario(ScenarioProvider):
    async def generate_traffic(self, intensity: str) -> AsyncGenerator[Dict[str, Any], None]:
        """Low frequency, highly randomized beaconing to evade detection."""
        base_interval = {"low": 0.5, "medium": 0.2, "high": 0.05}.get(intensity, 0.2)
        
        await emit_timeline_event("attack_phase_changed", {"phase": "Initial Beaconing (Stealth)"})
        
        while True:
            # Blend with benign traffic occasionally
            is_blended = random.random() > 0.7
            dst_ip = "8.8.8.8" if not is_blended else f"104.21.{random.randint(1,255)}.1"
            entropy = random.uniform(7.5, 7.99) if not is_blended else random.uniform(4.0, 6.0)
            
            packet = {
                "timestamp": time.time(),
                "source_ip": "192.168.1.100", # Specific compromised host
                "destination_ip": dst_ip,
                "destination_port": 443,
                "protocol": "TCP",
                "size": random.randint(60, 250), # DNS packet typical sizes
                "entropy": entropy,
                "is_doh": not is_blended,
                "is_suspicious": False,
                "suspicion_reason": "Randomized intervals",
                "source_type": "simulated",
                "behavioral_tags": ["stealth", "beaconing", "adaptive_entropy"]
            }
            yield packet
            
            # Fast jitter beacon (stealth but quick for demo)
            jitter = random.uniform(-base_interval * 0.2, base_interval * 0.2)
            await asyncio.sleep(max(0.05, base_interval + jitter))

class BurstAttackScenario(ScenarioProvider):
    async def generate_traffic(self, intensity: str) -> AsyncGenerator[Dict[str, Any], None]:
        """Massive flood of high entropy packets targeting resolvers."""
        await emit_timeline_event("attack_phase_changed", {"phase": "Targeted Burst Flood"})
        
        packet_count = 0
        while True:
            packet = {
                "timestamp": time.time(),
                "source_ip": f"192.168.1.{random.randint(100, 105)}",
                "destination_ip": "1.1.1.1", # Targeted resolver
                "destination_port": 443,
                "protocol": "TCP",
                "size": random.randint(1000, 1500), # Size escalation
                "entropy": random.uniform(7.8, 8.0), # Max entropy
                "is_doh": True,
                "is_suspicious": True,
                "suspicion_reason": "High frequency burst",
                "source_type": "simulated",
                "behavioral_tags": ["burst", "resolver_targeting", "entropy_spike"]
            }
            yield packet
            
            packet_count += 1
            if packet_count % 100 == 0:
                await emit_timeline_event("suspicious_behavior_detected", {"reason": "Traffic amplification pattern detected"})
                
            await asyncio.sleep(0.005) # Flood

class SlowExfiltrationScenario(ScenarioProvider):
    async def generate_traffic(self, intensity: str) -> AsyncGenerator[Dict[str, Any], None]:
        """Sporadic large chunks simulating data theft via DNS queries."""
        await emit_timeline_event("attack_phase_changed", {"phase": "Persistent Exfiltration"})
        
        while True:
            packet = {
                "timestamp": time.time(),
                "source_ip": "192.168.1.55",
                "destination_ip": "9.9.9.9",
                "destination_port": 443,
                "protocol": "TCP",
                "size": random.randint(800, 1200), # Chunked payloads
                "entropy": random.uniform(7.6, 7.9),
                "is_doh": True,
                "is_suspicious": True,
                "suspicion_reason": "Delayed timing jitter",
                "source_type": "simulated",
                "behavioral_tags": ["exfiltration", "chunked_payload", "pseudo_human_gaps"]
            }
            yield packet
            
            # Simulate pseudo-human browsing gaps (compressed for demo speed)
            if random.random() > 0.9:
                await emit_timeline_event("payload_exfiltration", {"status": "Chunk transmitted", "size": packet["size"]})
                await asyncio.sleep(random.uniform(0.3, 0.8))
            else:
                await asyncio.sleep(random.uniform(0.05, 0.2))

# --- Engine ---

class SimulationEngine:
    def __init__(self):
        self.scenarios = {
            "benign_traffic": BenignTrafficScenario(),
            "stealth_mode": StealthModeScenario(),
            "burst_attack": BurstAttackScenario(),
            "slow_exfiltration": SlowExfiltrationScenario()
        }
        self.current_task: Optional[asyncio.Task] = None
        self.active_simulation_id: Optional[str] = None
        self.scenario_name: Optional[str] = None
        self.intensity: str = "medium"

    async def _run_simulation(self):
        """Internal execution loop for the scenario."""
        scenario_provider = self.scenarios.get(self.scenario_name)
        if not scenario_provider:
            logger.error(f"Scenario {self.scenario_name} not found.")
            return
            
        await emit_timeline_event("scenario_started", {
            "simulation_id": self.active_simulation_id,
            "scenario": self.scenario_name,
            "intensity": self.intensity
        })
        
        try:
            # Asynchronously consume synthesized packets from the scenario provider
            async for packet in scenario_provider.generate_traffic(self.intensity):
                # Tag packet with simulation metadata
                packet["simulation_id"] = self.active_simulation_id
                packet["scenario_name"] = self.scenario_name
                packet["attack_phase"] = "ongoing"
                
                # Push through the centralized packet stream pipeline
                # (anomaly detection → ML inference → threat correlation → metrics)
                from realtime.packet_stream import packet_pipeline
                await packet_pipeline.ingest(packet)
                
        except asyncio.CancelledError:
            logger.info("Simulation cancelled.")
            await emit_timeline_event("scenario_completed", {"status": "cancelled", "simulation_id": self.active_simulation_id})
        except Exception as e:
            logger.error(f"Simulation error: {e}")
            await emit_timeline_event("scenario_completed", {"status": "error", "error": str(e)})

    def start_scenario(self, scenario_name: str, intensity: str = "medium"):
        """Starts a specified attack scenario asynchronously."""
        self.stop_scenario() # Ensure previous is stopped
        
        self.scenario_name = scenario_name
        self.intensity = intensity
        self.active_simulation_id = str(uuid.uuid4())
        
        self.current_task = asyncio.create_task(self._run_simulation())
        logger.info(f"Started simulation scenario: {scenario_name} (Intensity: {intensity})")
        return self.active_simulation_id

    def stop_scenario(self):
        """Halts the currently running scenario."""
        if self.current_task and not self.current_task.done():
            self.current_task.cancel()
            self.current_task = None
            self.active_simulation_id = None
            self.scenario_name = None
            logger.info("Simulation stopped.")

# Global instance
simulation_engine = SimulationEngine()
