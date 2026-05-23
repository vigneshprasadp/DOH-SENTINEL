"""
db/models.py

SQLAlchemy declarative models for DoH Sentinel.
Defines the schema for incident persistence and analytics.
"""

from sqlalchemy import Column, String, Float, Boolean, Text
from db.database import Base

class IncidentModel(Base):
    __tablename__ = "incidents"

    # Core Identifiers
    id = Column(String(36), primary_key=True, index=True)
    packet_id = Column(String(36), index=True, nullable=True)
    correlation_id = Column(String(36), index=True, nullable=True) # Future-proofing
    
    # Temporal & Network Context
    timestamp = Column(Float, index=True, nullable=False)
    source_ip = Column(String(45), index=True, nullable=True)
    destination_ip = Column(String(45), index=True, nullable=True)
    
    # Simulation Metadata
    scenario_name = Column(String(100), index=True, nullable=True)
    attack_phase = Column(String(100), nullable=True)
    simulation_mode = Column(Boolean, default=True)
    
    # Response Metrics
    action_taken = Column(String(50), nullable=False)
    severity = Column(String(50), index=True, nullable=False)
    threat_score = Column(Float, nullable=True)
    ensemble_confidence = Column(Float, nullable=True)
    processing_latency_ms = Column(Float, nullable=True)
    
    # Threat Intelligence & AI Reasoning
    threat_reason = Column(Text, nullable=True)
    ai_decision_summary = Column(Text, nullable=True)
    detected_behavior_tags = Column(Text, nullable=True)
    intel_tags = Column(Text, nullable=True)

# Note: Indexes are explicitly added via Column(index=True) for optimization
# specifically for timestamp, severity, scenario_name, source_ip, correlation_id
