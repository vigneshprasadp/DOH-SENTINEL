"""
realtime/broadcast.py

Centralized broadcast helpers for DoH Sentinel.
Provides typed broadcast functions that wrap the ConnectionManager,
enforcing consistent payload structure across all event publishers.
"""

import time
from typing import Dict, Any, Optional

from core.websocket_manager import manager
from realtime.events import CyberEvent


async def broadcast_system_heartbeat(
    active_connections: int,
    uptime_sec: float,
    packets_processed: int,
    simulation_active: bool = False,
):
    """Broadcasts a system health heartbeat to all clients."""
    await manager.broadcast(CyberEvent.SYSTEM_HEARTBEAT, {
        "timestamp": time.time(),
        "active_connections": active_connections,
        "uptime_sec": round(uptime_sec, 1),
        "packets_processed": packets_processed,
        "simulation_active": simulation_active,
    })


async def broadcast_traffic_stats(stats: Dict[str, Any]):
    """Broadcasts rolling traffic metrics to all clients."""
    await manager.broadcast(CyberEvent.TRAFFIC_STATS, stats)


async def broadcast_anomaly(
    packet_id: str,
    source_ip: str,
    anomaly_score: float,
    reasons: list,
):
    """Broadcasts a statistical anomaly detection event."""
    await manager.broadcast(CyberEvent.ANOMALY_DETECTED, {
        "packet_id": packet_id,
        "source_ip": source_ip,
        "anomaly_score": anomaly_score,
        "reasons": reasons,
        "timestamp": time.time(),
    })


async def broadcast_client_event(event_type: str, client_id: Optional[str] = None):
    """Broadcasts a connection lifecycle event."""
    await manager.broadcast(event_type, {
        "client_id": client_id,
        "timestamp": time.time(),
        "total_connections": len(manager.active_connections),
    })
