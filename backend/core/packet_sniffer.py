"""
core/packet_sniffer.py

Implements a high-performance asynchronous packet sniffing engine.
Uses Scapy in a background thread to prevent blocking the asyncio event loop.
Parsed packets are broadcasted via the WebSocket manager in real-time.
"""

import asyncio
import threading
from typing import Optional
from scapy.all import sniff
from scapy.packet import Packet

from core.websocket_manager import manager
from core.packet_parser import PacketParser
from core.detector import detector_engine
from utils.logger import setup_logger

logger = setup_logger("packet_sniffer")

class PacketSniffer:
    """
    Manages background packet capture and asynchronous processing.
    
    Packet Lifecycle:
    1. `scapy.sniff` runs in a dedicated thread capturing raw packets.
    2. The `_packet_callback` pushes captured packets to an `asyncio.Queue` in a thread-safe manner.
    3. The `_process_packets` async task pulls from the queue, preventing event loop starvation.
    4. `PacketParser` extracts features and applies heuristics.
    5. Interesting packets are broadcasted to frontend clients via `websocket_manager`.
    """
    def __init__(self, interface: Optional[str] = None):
        self.interface = interface
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=10000)
        self.parser = PacketParser()
        
        self.is_running = False
        self._sniff_thread: Optional[threading.Thread] = None
        self._process_task: Optional[asyncio.Task] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def start(self):
        """Starts the sniffing engine and background processing tasks."""
        if self.is_running:
            logger.warning("PacketSniffer is already running.")
            return
            
        self.is_running = True
        self._loop = asyncio.get_running_loop()
        
        # Start async processor
        self._process_task = asyncio.create_task(self._process_packets())
        
        # Start scapy sniffer in a background thread
        self._sniff_thread = threading.Thread(target=self._run_sniff, daemon=True)
        self._sniff_thread.start()
        
        logger.info(f"PacketSniffer started on interface: {self.interface or 'default'}")

    async def stop(self):
        """Safely shuts down the sniffing engine."""
        self.is_running = False
        if self._process_task:
            self._process_task.cancel()
            try:
                await self._process_task
            except asyncio.CancelledError:
                pass
        
        logger.info("PacketSniffer stopped.")

    def _packet_callback(self, packet: Packet):
        """
        Callback executed by Scapy for every packet.
        Must use `call_soon_threadsafe` because it runs in the background thread.
        """
        if self.is_running and self._loop:
            def _safe_put():
                try:
                    self.queue.put_nowait(packet)
                except asyncio.QueueFull:
                    pass
            # If queue is full, we drop packets to prevent memory overflow
            self._loop.call_soon_threadsafe(_safe_put)

    def _run_sniff(self):
        """Blocking scapy sniff call running in its own thread."""
        try:
            sniff(
                iface=self.interface,
                prn=self._packet_callback,
                store=False, # Do not store packets in memory to prevent OOM
                stop_filter=lambda p: not self.is_running
            )
        except Exception as e:
            logger.error(f"Error in sniffing thread: {e}")

    async def _process_packets(self):
        """Async worker that consumes the packet queue and broadcasts findings."""
        logger.info("Packet processor started.")
        while self.is_running:
            try:
                packet = await self.queue.get()
                
                # Extract features and detect DoH/suspicious behavior
                parsed_data = self.parser.parse_packet(packet)
                
                if parsed_data:
                    # Decide what to broadcast based on parsed features
                    if parsed_data["is_doh"]:
                        await manager.broadcast("tunnel_detected", {
                            "type": "DNS over HTTPS",
                            "source": parsed_data["source_ip"],
                            "destination": parsed_data["destination_ip"],
                            "entropy": parsed_data["entropy"]
                        })
                    
                    if parsed_data["is_suspicious"]:
                        await manager.broadcast("malicious_traffic", {
                            "threat_level": "WARNING",
                            "confidence": 0.85,
                            "description": parsed_data["suspicion_reason"],
                            "source": parsed_data["source_ip"]
                        })
                        
                    # Also broadcast generic packet detection for real-time traffic view
                    await manager.broadcast("packet_detected", {
                        "timestamp": parsed_data["timestamp"],
                        "source_ip": parsed_data["source_ip"],
                        "destination_ip": parsed_data["destination_ip"],
                        "protocol": parsed_data["protocol"],
                        "length": parsed_data["size"]
                    })
                    
                    # 6. Pass packet to ML Inference Engine for deep analysis
                    await detector_engine.process_packet_async(parsed_data)
                    
                self.queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error processing packet: {e}")
