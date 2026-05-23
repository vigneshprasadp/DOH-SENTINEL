"""
core/threat_engine.py

Threat Correlation Engine for DoH Sentinel.
Runs as an independent layer on top of ML inference to:
  - Correlate multi-packet events into campaign detection
  - Detect patterns that no single-packet model can catch:
      * Slow beaconing over long time windows
      * Coordinated multi-source attacks
      * Progressive entropy escalation
      * Repeated resolver targeting
  - Emit emerging threat events via WebSocket timeline
  - Maintain a rolling threat map per source IP
"""

import time
import asyncio
import uuid
from collections import defaultdict, deque
from typing import Dict, Any, List, Deque, Optional
from dataclasses import dataclass, field

from core.websocket_manager import manager
from utils.logger import setup_logger

logger = setup_logger("threat_engine")


@dataclass
class SourceBehaviorProfile:
    """Rolling behavioral profile for a single source IP."""
    ip: str
    events: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=200))
    threat_scores: Deque[float] = field(default_factory=lambda: deque(maxlen=200))
    doh_hit_count: int = 0
    high_entropy_count: int = 0
    resolver_targets: set = field(default_factory=set)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    campaign_id: Optional[str] = None
    campaign_escalated: bool = False


class ThreatCorrelationEngine:
    """
    Stateful threat correlation engine that operates above the packet-level ML detector.
    
    Architecture:
    ─────────────────────────────────────────────────────────
    PacketSniffer / AttackSimulator
            │
            ▼
    DetectorEngine (per-packet ML inference)
            │
            ▼
    ThreatCorrelationEngine  ← HERE
    (multi-packet campaign detection)
            │
            ▼
    WebSocket Broadcast → Frontend SOC Timeline
    ─────────────────────────────────────────────────────────
    
    Detection Methods:
    1. BEACON DETECTION: Consistent inter-arrival time variance
    2. ENTROPY ESCALATION: Rising entropy trend over N packets
    3. RESOLVER FLOOD: Multiple high-entropy packets to known DoH resolvers
    4. COORDINATED ATTACK: Multiple sources with simultaneous high threat scores
    """

    # Known DoH resolvers for targeted detection
    DOH_RESOLVERS = {
        "1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "8.8.4.4",
        "94.140.14.14", "208.67.222.222"
    }

    # Thresholds
    BEACON_MIN_PACKETS = 5
    BEACON_IAT_VARIANCE_THRESHOLD = 0.15   # Low variance = periodic beaconing
    ENTROPY_ESCALATION_WINDOW = 10
    ENTROPY_ESCALATION_DELTA = 0.8         # Entropy increase over window
    RESOLVER_FLOOD_THRESHOLD = 8           # Hits to known resolvers from one source
    COORDINATED_SOURCES_THRESHOLD = 3      # Number of sources firing simultaneously
    HIGH_THREAT_WINDOW_SEC = 10.0          # Time window for coordination detection

    def __init__(self):
        self.profiles: Dict[str, SourceBehaviorProfile] = {}
        self._profile_timeout = 300.0  # 5 minutes
        self._cleanup_counter = 0
        
        # Coordination tracking: timestamp → list of high-threat source IPs
        self._recent_high_threats: Deque[Dict[str, Any]] = deque(maxlen=500)
        
        logger.info("ThreatCorrelationEngine initialized.")

    def _get_or_create_profile(self, source_ip: str) -> SourceBehaviorProfile:
        """Returns existing profile or creates a fresh one."""
        if source_ip not in self.profiles:
            self.profiles[source_ip] = SourceBehaviorProfile(ip=source_ip)
        return self.profiles[source_ip]

    def _cleanup_stale_profiles(self):
        """Evicts profiles that haven't been seen recently."""
        now = time.time()
        stale = [ip for ip, p in self.profiles.items()
                 if (now - p.last_seen) > self._profile_timeout]
        for ip in stale:
            del self.profiles[ip]
        if stale:
            logger.debug(f"ThreatEngine: Evicted {len(stale)} stale profiles.")

    def _detect_beaconing(self, profile: SourceBehaviorProfile) -> Optional[str]:
        """
        Detects low-jitter periodic beaconing by measuring inter-arrival time variance.
        Real beacons have surprisingly consistent timing — just like a heartbeat.
        """
        if len(profile.events) < self.BEACON_MIN_PACKETS:
            return None

        timestamps = [e["timestamp"] for e in list(profile.events)[-20:]]
        if len(timestamps) < 3:
            return None

        iats = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        mean_iat = sum(iats) / len(iats)
        if mean_iat == 0:
            return None

        # Coefficient of Variation = std/mean (lower = more periodic)
        variance = sum((x - mean_iat) ** 2 for x in iats) / len(iats)
        std_iat = variance ** 0.5
        cv = std_iat / mean_iat

        if cv < self.BEACON_IAT_VARIANCE_THRESHOLD and mean_iat < 5.0:
            return (
                f"BEACON DETECTED — {len(timestamps)} packets, "
                f"IAT={mean_iat:.2f}s ± {std_iat:.3f}s (CV={cv:.3f})"
            )
        return None

    def _detect_entropy_escalation(self, profile: SourceBehaviorProfile) -> Optional[str]:
        """
        Detects a rising entropy trend — a strong indicator of DNS tunneling
        where payloads are increasingly base64/compressed data.
        """
        entropies = [e.get("entropy", 0) for e in profile.events
                     if e.get("entropy") is not None]
        if len(entropies) < self.ENTROPY_ESCALATION_WINDOW:
            return None

        recent = entropies[-self.ENTROPY_ESCALATION_WINDOW:]
        window_start = recent[0]
        window_end = recent[-1]
        delta = window_end - window_start

        if delta > self.ENTROPY_ESCALATION_DELTA:
            return (
                f"ENTROPY ESCALATION — rose from {window_start:.2f} → {window_end:.2f} "
                f"(Δ={delta:.2f}) over {self.ENTROPY_ESCALATION_WINDOW} packets"
            )
        return None

    def _detect_resolver_flood(self, profile: SourceBehaviorProfile) -> Optional[str]:
        """
        Flags excessive queries to known DoH resolvers from a single source.
        """
        if profile.doh_hit_count >= self.RESOLVER_FLOOD_THRESHOLD:
            targets = ", ".join(list(profile.resolver_targets)[:3])
            return (
                f"RESOLVER FLOOD — {profile.doh_hit_count} DoH hits from {profile.ip} "
                f"targeting [{targets}]"
            )
        return None

    def _detect_coordinated_attack(self, source_ip: str, threat_score: float) -> Optional[str]:
        """
        Detects simultaneous high-threat activity from multiple distinct source IPs.
        Indicative of coordinated botnet or DDoS campaigns.
        """
        if threat_score < 0.7:
            return None

        now = time.time()
        self._recent_high_threats.append({"ts": now, "ip": source_ip})

        # Count distinct IPs firing in the last window
        cutoff = now - self.HIGH_THREAT_WINDOW_SEC
        recent_ips = {e["ip"] for e in self._recent_high_threats if e["ts"] >= cutoff}

        if len(recent_ips) >= self.COORDINATED_SOURCES_THRESHOLD:
            return (
                f"COORDINATED ATTACK — {len(recent_ips)} distinct sources with high "
                f"threat scores within {self.HIGH_THREAT_WINDOW_SEC}s: "
                f"{', '.join(list(recent_ips)[:5])}"
            )
        return None

    async def process(self, packet_data: Dict[str, Any], threat_score: float):
        """
        Main entry point. Called after ML inference completes.
        Runs all detectors and emits timeline events for confirmed campaigns.
        """
        source_ip = packet_data.get("source_ip", "0.0.0.0")
        dst_ip = packet_data.get("destination_ip", "")
        entropy = packet_data.get("entropy", 0.0)

        # Update profile
        profile = self._get_or_create_profile(source_ip)
        profile.last_seen = time.time()
        profile.events.append({
            "timestamp": packet_data.get("timestamp", time.time()),
            "entropy": entropy,
            "size": packet_data.get("size", 0),
            "dst": dst_ip,
        })
        profile.threat_scores.append(threat_score)

        # Track DoH resolver hits
        if dst_ip in self.DOH_RESOLVERS or packet_data.get("is_doh"):
            profile.doh_hit_count += 1
            profile.resolver_targets.add(dst_ip)

        # Run detectors
        detections: List[Dict[str, Any]] = []

        beacon_result = self._detect_beaconing(profile)
        if beacon_result:
            detections.append({
                "type": "BEACON",
                "description": beacon_result,
                "severity": "High",
            })

        entropy_result = self._detect_entropy_escalation(profile)
        if entropy_result:
            detections.append({
                "type": "ENTROPY_ESCALATION",
                "description": entropy_result,
                "severity": "High",
            })

        resolver_result = self._detect_resolver_flood(profile)
        if resolver_result:
            detections.append({
                "type": "RESOLVER_FLOOD",
                "description": resolver_result,
                "severity": "Critical",
            })

        coord_result = self._detect_coordinated_attack(source_ip, threat_score)
        if coord_result:
            detections.append({
                "type": "COORDINATED_ATTACK",
                "description": coord_result,
                "severity": "Critical",
            })

        # Broadcast any findings
        for detection in detections:
            if not profile.campaign_escalated or detection["severity"] == "Critical":
                campaign_id = profile.campaign_id or str(uuid.uuid4())
                profile.campaign_id = campaign_id
                profile.campaign_escalated = True

                await manager.broadcast("emerging_threat_detected", {
                    "campaign_id": campaign_id,
                    "source_ip": source_ip,
                    "detection_type": detection["type"],
                    "description": detection["description"],
                    "severity": detection["severity"],
                    "timestamp": time.time(),
                    "profile_summary": {
                        "total_packets": len(profile.events),
                        "doh_hits": profile.doh_hit_count,
                        "mean_threat_score": round(
                            sum(profile.threat_scores) / max(1, len(profile.threat_scores)), 3
                        ),
                        "first_seen": profile.first_seen,
                    }
                })
                logger.warning(
                    f"[ThreatEngine] {detection['type']} from {source_ip}: {detection['description'][:80]}"
                )

        # Periodic cleanup
        self._cleanup_counter += 1
        if self._cleanup_counter % 500 == 0:
            self._cleanup_stale_profiles()


# Global singleton
threat_correlation_engine = ThreatCorrelationEngine()
