"""
app.py

Main FastAPI application for DoH Sentinel.
Configures routes, WebSocket endpoints, lifecycle events,
periodic heartbeat broadcasting, and SHAP service startup.
"""

import asyncio
import time
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes import websocket as websocket_route
from api.routes import simulation as simulation_route
from api.routes import traffic as traffic_route
from core.packet_sniffer import PacketSniffer
from core.websocket_manager import manager
from db.database import init_db
from services.shap_service import shap_service
from services.traffic_service import traffic_service
from realtime.broadcast import broadcast_system_heartbeat, broadcast_traffic_stats
from utils.logger import setup_logger

logger = setup_logger("app")

app = FastAPI(
    title="DoH Sentinel API",
    description="AI-powered DNS-over-HTTPS threat detection and response platform.",
    version="2.0.4",
)

# CORS — allow frontend dev server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register Routers
app.include_router(websocket_route.router, prefix="/api", tags=["websockets"])
app.include_router(simulation_route.router, prefix="/api/simulation", tags=["simulation"])
app.include_router(traffic_route.router, prefix="/api/traffic", tags=["traffic"])

# Global sniffer instance
sniffer = PacketSniffer()

# Track app start time
_app_start_time = time.time()
_total_packets = 0


async def _heartbeat_loop():
    """
    Broadcasts system heartbeat every 10 seconds to all connected clients.
    Frontend uses this to:
      - Confirm backend is alive
      - Update connection status indicator
      - Trigger periodic dashboard refresh
    """
    while True:
        try:
            await asyncio.sleep(10)
            snapshot = traffic_service.get_snapshot()
            await broadcast_system_heartbeat(
                active_connections=len(manager.active_connections),
                uptime_sec=round(time.time() - _app_start_time, 1),
                packets_processed=snapshot["total_packets"],
                simulation_active=False,
            )
            # Also push latest traffic stats to the frontend
            await broadcast_traffic_stats(snapshot)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Heartbeat error: {e}")


@app.on_event("startup")
async def startup_event():
    """Application startup: initialize DB, start sniffer, SHAP service, and heartbeat."""
    logger.info("═══════════════════════════════════════════════")
    logger.info("  DoH Sentinel AI Defense System  v2.0.4")
    logger.info("═══════════════════════════════════════════════")

    # Initialize database schema
    await init_db()
    logger.info("Database schema initialized.")

    # Start SHAP background worker
    shap_service.start()
    logger.info("SHAP async service started.")

    # Start physical packet sniffer (concurrent with simulations)
    sniffer.start()
    logger.info("Packet sniffer started.")

    # Start heartbeat broadcaster
    asyncio.create_task(_heartbeat_loop())
    logger.info("Heartbeat broadcaster active (10s interval).")

    logger.info("All systems operational. Listening on http://0.0.0.0:8000")


@app.on_event("shutdown")
async def shutdown_event():
    """Graceful shutdown of all subsystems."""
    logger.info("Initiating graceful shutdown...")
    shap_service.stop()
    await sniffer.stop()
    logger.info("DoH Sentinel shutdown complete.")


@app.get("/api/health")
async def health_check():
    """Quick liveness probe for load balancers and monitoring."""
    return {
        "status": "online",
        "version": "2.0.4",
        "uptime_sec": round(time.time() - _app_start_time, 1),
        "active_connections": len(manager.active_connections),
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
    )
