"""
core/packet_parser.py

Handles the parsing of raw packets captured by the sniffer. Extracts key features
such as packet size, IPs, protocol, and calculates payload entropy to detect encryption.
Maintains state to detect suspicious behavior like beaconing and repeated requests.
"""

import math
from typing import Dict, Any, Tuple, Optional
from scapy.packet import Packet
from scapy.layers.inet import IP, TCP, UDP

class PacketParser:
    def __init__(self):
        # Known DoH resolver IPs for heuristic detection
        self.known_doh_resolvers = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"}
        
        # State tracking for beaconing detection
        # Format: {(src_ip, dst_ip): {"last_time": float, "intervals": list[float], "count": int}}
        self.flow_state: Dict[Tuple[str, str], Dict[str, Any]] = {}
        
        # Configuration for heuristics
        self.entropy_threshold = 7.0 # High Shannon entropy suggests encryption
        self.beaconing_variance_threshold = 0.5 # Low variance in arrival time suggests beaconing
        self.beaconing_min_packets = 5

    def _calculate_entropy(self, payload: bytes) -> float:
        """
        Calculates the Shannon entropy of a packet payload.
        High entropy (>7.0) typically indicates compressed or encrypted data (like TLS/DoH).
        """
        if not payload:
            return 0.0
            
        entropy = 0.0
        length = len(payload)
        frequencies = {}
        
        for byte in payload:
            frequencies[byte] = frequencies.get(byte, 0) + 1
            
        for freq in frequencies.values():
            prob = freq / length
            entropy -= prob * math.log2(prob)
            
        return entropy

    def _update_state_and_check_beaconing(self, src_ip: str, dst_ip: str, current_time: float) -> bool:
        """
        Updates flow state and returns True if beaconing is detected.
        """
        flow_key = (src_ip, dst_ip)
        if flow_key not in self.flow_state:
            self.flow_state[flow_key] = {"last_time": current_time, "intervals": [], "count": 1}
            return False
            
        state = self.flow_state[flow_key]
        interval = current_time - state["last_time"]
        state["last_time"] = current_time
        state["count"] += 1
        
        # Keep last 10 intervals
        state["intervals"].append(interval)
        if len(state["intervals"]) > 10:
            state["intervals"].pop(0)
            
        # Check for beaconing if we have enough packets
        if state["count"] >= self.beaconing_min_packets and len(state["intervals"]) >= 5:
            avg = sum(state["intervals"]) / len(state["intervals"])
            variance = sum((x - avg) ** 2 for x in state["intervals"]) / len(state["intervals"])
            
            # If packets arrive at highly regular intervals, it might be beaconing
            if variance < self.beaconing_variance_threshold and avg > 0:
                return True
                
        return False

    def parse_packet(self, packet: Packet) -> Optional[Dict[str, Any]]:
        """
        Extracts features from a scapy Packet, applies heuristics, and returns a structured dictionary.
        Returns None if the packet is not IP traffic (e.g. ARP, STP).
        
        Extracted features:
        - src_ip, dst_ip, size, timing
        - protocol (TCP/UDP)
        - entropy (if payload exists)
        - is_doh: True if heuristics match DoH traffic
        - is_suspicious: True if beaconing or abnormal repeated requests
        """
        if not packet.haslayer(IP):
            return None
            
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        size = len(packet)
        timestamp = float(packet.time)
        
        protocol = "UNKNOWN"
        dst_port = 0
        payload = b""
        
        if packet.haslayer(TCP):
            protocol = "TCP"
            tcp_layer = packet[TCP]
            dst_port = tcp_layer.dport
            if tcp_layer.payload:
                payload = bytes(tcp_layer.payload)
        elif packet.haslayer(UDP):
            protocol = "UDP"
            udp_layer = packet[UDP]
            dst_port = udp_layer.dport
            if udp_layer.payload:
                payload = bytes(udp_layer.payload)
                
        entropy = self._calculate_entropy(payload)
        is_beaconing = self._update_state_and_check_beaconing(src_ip, dst_ip, timestamp)
        
        # DoH Heuristics Detection
        # DNS over HTTPS operates over TCP port 443, has high entropy (TLS), and often hits known resolvers
        is_doh = False
        if protocol == "TCP" and dst_port == 443:
            if entropy > self.entropy_threshold or dst_ip in self.known_doh_resolvers:
                is_doh = True
                
        result = {
            "timestamp": timestamp,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "protocol": protocol,
            "size": size,
            "entropy": round(entropy, 2),
            "is_doh": is_doh,
            "is_suspicious": is_beaconing,
            "suspicion_reason": "Beaconing detected" if is_beaconing else None
        }
        
        return result
