"""
api/routes/websocket.py

FastAPI routes for handling WebSocket connections. This exposes the endpoints
that frontend clients connect to for real-time cybersecurity telemetry.
"""

import asyncio
import logging
import json
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from core.websocket_manager import manager

logger = logging.getLogger(__name__)

router = APIRouter()

@router.websocket("/ws/stream")
async def websocket_endpoint(websocket: WebSocket):
    """
    Main WebSocket endpoint for real-time telemetry and alerts.
    
    Flow:
    1. Accepts connection via the ConnectionManager.
    2. Enters an asynchronous receive loop to listen for client messages.
    3. Handles heartbeats ('ping'/'pong') to keep the connection alive and
       prevent proxy/load-balancer timeouts.
    4. Handles disconnections and exceptions gracefully.
    """
    await manager.connect(websocket)
    try:
        while True:
            # Wait for any messages from the client
            # Using receive_text for efficiency, parsing heartbeat payloads
            data = await websocket.receive_text()
            
            # Heartbeat/ping support to keep the connection alive
            # The client should send a 'ping' string or {"type": "ping"} periodically
            try:
                parsed_data = json.loads(data)
                msg_type = parsed_data.get("type", "").lower()
            except json.JSONDecodeError:
                msg_type = data.strip().lower()

            if msg_type == "ping":
                # Respond with a pong payload
                await manager.send_personal_message({
                    "type": "pong",
                    "status": "alive"
                }, websocket)
            else:
                # Hook for handling other client-side messages (e.g., acknowledge alerts)
                logger.debug(f"Received unknown message from client: {data}")
                
    except WebSocketDisconnect:
        logger.info("Client initiated disconnect or connection dropped.")
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"Unexpected WebSocket error in route: {e}")
        manager.disconnect(websocket)
