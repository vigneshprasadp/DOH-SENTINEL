"""
services/intel_service.py

Threat Intelligence Engine for DoH Sentinel.
Provides fast in-memory LRU caching for IP reputations with async background
lookups for unknown IPs to avoid blocking the real-time inference pipeline.
Emits WebSocket events for SOC timeline visualization and dynamic threat scoring.
"""

import time
import asyncio
import uuid
import logging
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional

from core.websocket_manager import manager
from utils.logger import setup_logger

logger = setup_logger("intel_service")


class ThreatIntelProvider(ABC):
    """Abstract interface for threat feed providers."""
    @abstractmethod
    async def fetch_reputation(self, ip: str) -> Dict[str, Any]:
        pass


class LocalSimulatedProvider(ThreatIntelProvider):
    """Simulates an external API lookup (e.g. VirusTotal) with a mocked delay."""
    def __init__(self):
        # Known malicious IPs for simulation
        self.known_malicious = {
            "1.1.1.1": {"score": 0.85, "tags": ["INTEL: Known DoH Resolver"], "family": "DoH_Tunnel"},
            "8.8.8.8": {"score": 0.70, "tags": ["INTEL: Known DoH Resolver"], "family": "DoH_Tunnel"},
            "9.9.9.9": {"score": 0.95, "tags": ["INTEL: Suspicious Exfiltration Target"], "family": "Data_Theft"},
            "192.168.1.100": {"score": 0.99, "tags": ["INTEL: Known Compromised Host"], "family": "Botnet_Node"},
            "192.168.1.55": {"score": 0.90, "tags": ["INTEL: Suspected Exfiltration Source"], "family": "Data_Theft"}
        }

    async def fetch_reputation(self, ip: str) -> Dict[str, Any]:
        """Simulates network latency and returns a reputation result."""
        await asyncio.sleep(0.5) # Simulate network delay
        
        if ip in self.known_malicious:
            data = self.known_malicious[ip]
            return {
                "intel_match": True,
                "reputation_score": data["score"],
                "threat_feed_source": "Simulated_OTX",
                "intel_tags": data["tags"],
                "known_attack_family": data["family"]
            }
        
        # Benign fallback
        return {
            "intel_match": False,
            "reputation_score": 0.0,
            "threat_feed_source": "Simulated_OTX",
            "intel_tags": [],
            "known_attack_family": "None"
        }


class ThreatIntelService:
    def __init__(self):
        self.provider = LocalSimulatedProvider()
        
        # LRU Cache implementation
        self.cache: Dict[str, Dict[str, Any]] = {}
        self.cache_ttl = 3600 # 1 hour TTL
        self.max_cache_size = 10000
        
        # Async deduplication lock for pending lookups
        self._pending_lookups: set = set()
        
        # Metrics
        self.metrics = {"hits": 0, "misses": 0}

    def _cleanup_cache(self):
        """Removes expired entries from the cache."""
        current_time = time.time()
        expired = [k for k, v in self.cache.items() if (current_time - v["timestamp"]) > self.cache_ttl]
        for k in expired:
            del self.cache[k]
            
        if len(self.cache) > self.max_cache_size:
            # Drop oldest 20%
            sorted_items = sorted(self.cache.items(), key=lambda item: item[1]["timestamp"])
            drop_count = int(self.max_cache_size * 0.2)
            for k, _ in sorted_items[:drop_count]:
                del self.cache[k]

    def check_ip_fast(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        O(1) synchronous check. Returns cached reputation immediately.
        If not found, triggers a background lookup and returns None.
        """
        if ip in self.cache:
            entry = self.cache[ip]
            if (time.time() - entry["timestamp"]) <= self.cache_ttl:
                self.metrics["hits"] += 1
                return entry["data"]
                
        # Cache miss or expired
        self.metrics["misses"] += 1
        
        # Trigger background fetch safely without blocking
        if ip not in self._pending_lookups:
            self._pending_lookups.add(ip)
            asyncio.create_task(self._background_fetch(ip))
            
        return None

    async def _background_fetch(self, ip: str):
        """Background task to fetch and cache reputation safely."""
        try:
            reputation = await self.provider.fetch_reputation(ip)
            
            # Update Cache safely
            self._cleanup_cache()
            self.cache[ip] = {
                "timestamp": time.time(),
                "data": reputation
            }
            
            # Broadcast if it's an emerging threat (intel_match == True)
            if reputation.get("intel_match"):
                await manager.broadcast("intel_update", {
                    "event": "emerging_threat_detected",
                    "ip": ip,
                    "reputation": reputation,
                    "timestamp": time.time()
                })
                logger.info(f"Threat Intel Update: Emerging threat detected on {ip} - {reputation.get('intel_tags')}")
                
        except Exception as e:
            logger.error(f"Threat Intel fetch failed for {ip}: {e}")
        finally:
            self._pending_lookups.discard(ip)

# Global singleton
intel_service = ThreatIntelService()
