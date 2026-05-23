"""
core/websocket_manager.py

This module contains the production-grade ConnectionManager for handling real-time
WebSocket communication in the DoH Sentinel platform. It provides a scalable
async architecture for broadcasting high-frequency cybersecurity events to
connected clients.

Example Event Payloads:

1. packet_detected
{
    "type": "packet_detected",
    "data": { "timestamp": "2023-10-27T10:00:00Z", "source_ip": "192.168.1.100", "protocol": "UDP", "length": 1500 }
}

2. malicious_traffic
{
    "type": "malicious_traffic",
    "data": { "threat_level": "CRITICAL", "confidence": 0.98, "description": "Suspicious DNS query volume" }
}

3. tunnel_detected
{
    "type": "tunnel_detected",
    "data": { "type": "DNS over HTTPS", "destination_ip": "1.1.1.1", "duration_sec": 45 }
}

4. ai_response
{
    "type": "ai_response",
    "data": { "model": "XGBoost", "prediction": "Anomalous", "shap_values": {"feature_a": 0.5, "feature_b": -0.2} }
}

5. packet_blocked
{
    "type": "packet_blocked",
    "data": { "reason": "Matched DoH signature", "action_taken": "DROP", "rule_id": 1045 }
}
"""

import asyncio
import logging
from typing import List, Dict, Any
from fastapi import WebSocket, WebSocketDisconnect
from starlette.websockets import WebSocketState

logger = logging.getLogger(__name__)

class ConnectionManager:
    """
    Manages active WebSocket connections and broadcasts cybersecurity events.
    
    Async Architecture:
    - Uses Python's asyncio to handle multiple concurrent frontend clients efficiently.
    - Non-blocking I/O allows scaling to thousands of events per second without
      blocking the main event loop.
    - Active connections are stored in a simple registry (List) for fast iteration.
    - Uses asyncio.gather for parallel event broadcasting.
      
    Real-Time Communication Flow:
    1. Client initiates WebSocket connection -> `connect()` is called.
    2. Connection is stored in the `active_connections` registry.
    3. Backend processes traffic/threats -> calls `broadcast()`.
    4. `broadcast()` iterates through connections and sends JSON payloads concurrently.
    5. Client disconnects/fails -> `disconnect()` removes from registry safely.
    """
    
    def __init__(self):
        # Registry to maintain active WebSocket connections
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        """
        Accepts a new WebSocket connection and adds it to the registry.
        """
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"Client connected. Total active clients: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket) -> None:
        """
        Removes a WebSocket connection from the registry gracefully.
        """
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"Client disconnected. Total active clients: {len(self.active_connections)}")

    async def send_personal_message(self, message: Dict[str, Any], websocket: WebSocket) -> None:
        """
        Sends a direct JSON message to a specific client.
        
        Args:
            message (Dict[str, Any]): The payload to send.
            websocket (WebSocket): The target client connection.
        """
        if websocket.client_state == WebSocketState.CONNECTED:
            try:
                await websocket.send_json(message)
            except WebSocketDisconnect:
                self.disconnect(websocket)
            except Exception as e:
                logger.error(f"Error sending personal message: {e}")
                self.disconnect(websocket)

    async def broadcast(self, event_type: str, payload: Dict[str, Any]) -> None:
        """
        Broadcasts a structured cybersecurity event to all connected clients.
        
        Event Broadcasting Strategy:
        - We structure messages with a clear `type` and `data` field so the
          frontend can route events to the correct UI component.
        - We use `asyncio.gather` for parallel broadcasting to minimize latency
          when sending to multiple clients simultaneously, ensuring scalable throughput.
        
        Args:
            event_type (str): The type of cybersecurity event (e.g., 'packet_detected').
            payload (Dict[str, Any]): The actual event telemetry data.
        """
        if not self.active_connections:
            return

        message = {
            "type": event_type,
            "data": payload
        }
        
        # Create a list of tasks for sending to all active clients concurrently
        send_tasks = [self._safe_send(connection, message) for connection in self.active_connections]
            
        # Execute all send operations in parallel
        await asyncio.gather(*send_tasks, return_exceptions=True)

    async def _safe_send(self, websocket: WebSocket, message: Dict[str, Any]) -> None:
        """
        Safely sends a message to a single WebSocket. Disconnects on failure.
        """
        if websocket.client_state == WebSocketState.CONNECTED:
            try:
                await websocket.send_json(message)
            except WebSocketDisconnect:
                self.disconnect(websocket)
            except Exception as e:
                logger.error(f"Failed to broadcast message to a client: {e}")
                self.disconnect(websocket)

# Global singleton manager instance for application-wide use
manager = ConnectionManager()
