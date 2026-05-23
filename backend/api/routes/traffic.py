"""
api/routes/traffic.py

REST endpoints exposing live traffic metrics and system health
for the DoH Sentinel frontend dashboard.
"""

from fastapi import APIRouter
from services.traffic_service import traffic_service
from services.shap_service import shap_service
from core.websocket_manager import manager
from realtime.packet_stream import packet_pipeline
import time

router = APIRouter()

_start_time = time.time()


@router.get("/stats")
async def get_traffic_stats():
    """Returns a rolling snapshot of all network traffic metrics."""
    return traffic_service.get_snapshot()


@router.get("/health")
async def get_system_health():
    """Returns backend system health for the frontend status bar."""
    return {
        "status": "online",
        "uptime_sec": round(time.time() - _start_time, 1),
        "active_ws_connections": len(manager.active_connections),
        "pipeline_stats": packet_pipeline.stats,
        "shap_stats": shap_service.stats,
    }


@router.get("/shap/recent")
async def get_recent_shap(limit: int = 10):
    """Returns the most recent SHAP explanations."""
    return {
        "explanations": shap_service.get_recent_explanations(limit=limit)
    }
