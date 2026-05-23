"""
core/detector.py

Production-grade real-time ML inference engine for DoH Sentinel.
Implements an event-driven pipeline that maps packet features into a rolling flow aggregator,
performs ensemble inference (RF, XGBoost, LightGBM, NN), handles graceful model degradation,
and broadcasts threat scores and async SHAP explanations via WebSockets.
"""

import os
import time
import asyncio
import logging
import uuid
from typing import Dict, Any, List, Optional, Tuple

import numpy as np
import pandas as pd
import joblib

try:
    from tensorflow.keras.models import load_model
except ImportError:
    load_model = None

# Avoid importing heavy SHAP globally if possible, but required for explainer
import shap

from core.websocket_manager import manager
from core.response_engine import response_engine
from services.intel_service import intel_service
from utils.logger import setup_logger

logger = setup_logger("detector_engine")

class DetectorEngine:
    def __init__(self, models_dir: str = "models/saved_models"):
        self.models_dir = models_dir
        
        # Threat Thresholds
        self.risk_thresholds = {
            "Low": 0.0,
            "Medium": 0.4,
            "High": 0.7,
            "Critical": 0.9
        }
        
        # Flow Aggregator Cache (Rolling Session Statistics)
        # Format: {(src, dst, proto): {"packet_count": int, "bytes": int, "start_time": float, "last_time": float, ...}}
        self.active_flows: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self.flow_timeout = 60.0 # Expire flows after 60 seconds of inactivity
        
        # Load ML Assets
        self.feature_names = []
        self.scaler = None
        self.explainer = None
        
        # Models
        self.rf_model = None
        self.xgb_model = None
        self.lgb_model = None
        self.nn_model = None
        
        self._load_assets()

    def _load_assets(self):
        """Loads models, scalers, and feature names from disk safely."""
        logger.info("Loading ML assets into DetectorEngine...")
        try:
            # Load Feature Names
            feat_path = os.path.join(self.models_dir, "feature_names.pkl")
            if os.path.exists(feat_path):
                self.feature_names = joblib.load(feat_path)
            else:
                logger.warning(f"Feature names not found at {feat_path}. Using fallback defaults.")
                self.feature_names = ["SourcePort", "DestinationPort", "Duration", "FlowBytesSent", "packet_len_entropy"] # Fallback abbreviated list
                
            # Load Scaler
            scaler_path = os.path.join(self.models_dir, "scaler.pkl")
            if os.path.exists(scaler_path):
                self.scaler = joblib.load(scaler_path)
                
            # Load Models
            rf_path = os.path.join(self.models_dir, "random_forest.pkl")
            if os.path.exists(rf_path):
                self.rf_model = joblib.load(rf_path)
                
            xgb_path = os.path.join(self.models_dir, "xgboost.pkl")
            if os.path.exists(xgb_path):
                self.xgb_model = joblib.load(xgb_path)
                
            lgb_path = os.path.join(self.models_dir, "lightgbm.pkl")
            if os.path.exists(lgb_path):
                self.lgb_model = joblib.load(lgb_path)
                
            nn_path = os.path.join(self.models_dir, "nn_model.h5")
            if os.path.exists(nn_path) and load_model:
                self.nn_model = load_model(nn_path)
                
            # Load SHAP Explainer (assuming TreeExplainer on RF for speed)
            explainer_path = os.path.join(self.models_dir, "shap_explainer.pkl")
            if os.path.exists(explainer_path):
                self.explainer = joblib.load(explainer_path)
                
            logger.info("ML assets loaded successfully.")
        except Exception as e:
            logger.error(f"Error loading ML assets: {e}")

    def _cleanup_expired_flows(self, current_time: float):
        """Removes flows from the aggregator cache that have exceeded the timeout."""
        expired = [k for k, v in self.active_flows.items() if (current_time - v["last_time"]) > self.flow_timeout]
        for k in expired:
            del self.active_flows[k]

    def _update_flow_stats(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Maintains a rolling flow aggregator for session statistics to approximate 
        the 37 flow-level features requested by the models.
        """
        current_time = packet_data.get("timestamp", time.time())
        src = packet_data.get("source_ip", "0.0.0.0")
        dst = packet_data.get("destination_ip", "0.0.0.0")
        proto = packet_data.get("protocol", "UNKNOWN")
        size = packet_data.get("size", 0)
        entropy = packet_data.get("entropy", 0.0)
        dport = packet_data.get("destination_port", 0)
        sport = 0 # Defaulting sport since packet_sniffer doesn't extract it currently
        
        flow_key = (src, dst, proto)
        
        self._cleanup_expired_flows(current_time)
        
        if flow_key not in self.active_flows:
            self.active_flows[flow_key] = {
                "start_time": current_time,
                "last_time": current_time,
                "packet_count": 0,
                "total_bytes": 0,
                "sizes": [],
                "entropies": [],
                "dport": dport,
                "sport": sport
            }
            
        flow = self.active_flows[flow_key]
        flow["last_time"] = current_time
        flow["packet_count"] += 1
        flow["total_bytes"] += size
        flow["sizes"].append(size)
        flow["entropies"].append(entropy)
        
        # Keep sliding window small for memory efficiency
        if len(flow["sizes"]) > 100:
            flow["sizes"].pop(0)
            flow["entropies"].pop(0)
            
        return flow

    def preprocess_features(self, flow: Dict[str, Any]) -> np.ndarray:
        """
        Maps the rolling flow statistics into the precise 37-feature array expected by the ML models.
        Applies zero-padding for unimplemented features as a Phase 1 fallback strategy.
        """
        # Calculate derived flow statistics
        duration = flow["last_time"] - flow["start_time"]
        duration = duration if duration > 0 else 0.001
        
        mean_size = np.mean(flow["sizes"]) if flow["sizes"] else 0.0
        var_size = np.var(flow["sizes"]) if len(flow["sizes"]) > 1 else 0.0
        mean_entropy = np.mean(flow["entropies"]) if flow["entropies"] else 0.0
        bytes_per_sec = flow["total_bytes"] / duration
        
        # Map to expected feature names dynamically
        feature_dict = {}
        for f in self.feature_names:
            if f == "Duration":
                feature_dict[f] = duration
            elif f == "SourcePort":
                feature_dict[f] = flow.get("sport", 0)
            elif f == "DestinationPort":
                feature_dict[f] = flow.get("dport", 0)
            elif f == "FlowBytesSent":
                feature_dict[f] = flow["total_bytes"]
            elif f == "packet_len_entropy":
                feature_dict[f] = mean_entropy
            elif f == "PacketLengthMean":
                feature_dict[f] = mean_size
            elif f == "PacketLengthVariance":
                feature_dict[f] = var_size
            elif f == "bytes_per_sec":
                feature_dict[f] = bytes_per_sec
            else:
                feature_dict[f] = 0.0 # Zero-padding / Fallback for Phase 1
                
        # Convert to DataFrame to ensure correct order
        df = pd.DataFrame([feature_dict], columns=self.feature_names)
        X = df.values
        
        # Scale if scaler is available
        if self.scaler:
            try:
                X = self.scaler.transform(X)
            except Exception as e:
                logger.error(f"Scaler transform failed: {e}")
                
        return X

    def _predict_model(self, model, X: np.ndarray, model_name: str) -> Optional[float]:
        """Safely executes inference for a single model with graceful degradation."""
        if model is None:
            return None
        try:
            # Neural networks usually output direct probabilities, Scikit models use predict_proba
            if hasattr(model, "predict_proba"):
                probs = model.predict_proba(X)
                return float(probs[0][1]) # Return probability of positive class (Threat/DoH)
            else:
                prob = model.predict(X)
                return float(prob[0][0])
        except Exception as e:
            logger.error(f"Model inference failed for {model_name}: {e}")
            return None

    def ensemble_predict(self, X: np.ndarray) -> Tuple[float, Dict[str, float]]:
        """
        Computes threat score using an ensemble of models.
        Currently uses simple averaging, but is structured to support weighted 
        averaging (validation accuracy, F1-score) in future updates.
        Handles graceful degradation if one or more models fail.
        """
        predictions = {}
        
        rf_pred = self._predict_model(self.rf_model, X, "RandomForest")
        if rf_pred is not None: predictions["RF"] = rf_pred
            
        xgb_pred = self._predict_model(self.xgb_model, X, "XGBoost")
        if xgb_pred is not None: predictions["XGB"] = xgb_pred
            
        lgb_pred = self._predict_model(self.lgb_model, X, "LightGBM")
        if lgb_pred is not None: predictions["LGBM"] = lgb_pred
            
        nn_pred = self._predict_model(self.nn_model, X, "NeuralNet")
        if nn_pred is not None: predictions["NN"] = nn_pred
            
        if not predictions:
            logger.warning("All models failed or none loaded. Defaulting to 0 threat score.")
            return 0.0, {}
            
        # Extensible Ensemble Logic:
        # Phase 1: Simple Mean Averaging
        # Phase 2: Weighted Mean using a weights dictionary (e.g., weights = {"RF": 0.4, "XGB": 0.4, "LGBM": 0.2})
        threat_score = sum(predictions.values()) / len(predictions)
        
        return threat_score, predictions

    def categorize_risk(self, threat_score: float) -> str:
        """Categorizes the numerical threat score into a risk band."""
        if threat_score >= self.risk_thresholds["Critical"]:
            return "Critical"
        elif threat_score >= self.risk_thresholds["High"]:
            return "High"
        elif threat_score >= self.risk_thresholds["Medium"]:
            return "Medium"
        return "Low"

    async def explain_prediction_async(self, X: np.ndarray, packet_id: str):
        """
        Background task to generate SHAP explanations for Medium+ threats without 
        blocking the real-time inference pipeline.
        """
        if self.explainer is None:
            return
            
        try:
            # Run SHAP explainer in a thread because it is CPU bound and synchronous
            loop = asyncio.get_running_loop()
            shap_values = await loop.run_in_executor(None, self.explainer.shap_values, X)
            
            # Extract top 3 features by absolute SHAP value
            if isinstance(shap_values, list):
                # For some models predict_proba returns a list of arrays (one per class)
                sv = shap_values[1][0] 
            else:
                sv = shap_values[0]
                
            feature_importance = {}
            top_indices = np.argsort(np.abs(sv))[-3:][::-1]
            for idx in top_indices:
                feature_name = self.feature_names[idx] if idx < len(self.feature_names) else f"Feature_{idx}"
                feature_importance[feature_name] = float(sv[idx])
                
            # Broadcast the SHAP summary via WebSocket
            await manager.broadcast("shap_explanation", {
                "packet_id": packet_id,
                "top_features": feature_importance
            })
            
        except Exception as e:
            logger.error(f"SHAP explanation failed for packet {packet_id}: {e}")

    async def process_packet_async(self, packet_data: Dict[str, Any]):
        """
        Main entry point for the event-driven inference pipeline.
        Accepts packet data from the sniffer, aggregates flows, runs the ensemble,
        and broadcasts structured results via WebSockets.
        """
        start_time = time.perf_counter()
        packet_id = str(uuid.uuid4())
        
        # 1. Flow Aggregation & Feature Mapping
        flow_stats = self._update_flow_stats(packet_data)
        X = self.preprocess_features(flow_stats)
        
        # 2. Ensemble Inference
        ml_score, model_preds = self.ensemble_predict(X)
        threat_score = ml_score
        
        # 3. Threat Intelligence Enrichment (O(1) fast-path cache check)
        src_ip = packet_data.get("source_ip", "0.0.0.0")
        dst_ip = packet_data.get("destination_ip", "0.0.0.0")
        
        intel_data = None
        for ip in [src_ip, dst_ip]:
            rep = intel_service.check_ip_fast(ip)
            if rep and rep.get("intel_match"):
                intel_data = rep
                break
                
        # Apply Intel Score Amplifier if a known threat is found
        intel_tags = []
        if intel_data:
            # Threat Score = 70% ML Behavioral + 30% Threat Intel (Bounded to 1.0)
            threat_score = min(1.0, (ml_score * 0.7) + (intel_data["reputation_score"] * 0.3))
            intel_tags = intel_data.get("intel_tags", [])
        
        # Combine tags
        behavior_tags = packet_data.get("suspicion_reason", "None")
        if behavior_tags == "None":
            behavior_tags = ""
        combined_tags = f"{behavior_tags} | {', '.join(intel_tags)}".strip(" |")
        if not combined_tags:
            combined_tags = "None"
        
        # 4. Risk Categorization
        risk_level = self.categorize_risk(threat_score)
        
        # Calculate latency
        latency_ms = (time.perf_counter() - start_time) * 1000
        
        # 5. Asynchronous SHAP Generation (Optimization: Only for Medium+ threats)
        shap_summary = None
        if risk_level in ["Medium", "High", "Critical"]:
            # Kick off async background task so it doesn't block broadcasting
            asyncio.create_task(self.explain_prediction_async(X, packet_id))
            shap_summary = "Generating asynchronously..."
        else:
            shap_summary = "N/A (Low Risk)"
            
        # 6. Broadcast ai_response Payload
        payload = {
            "packet_id": packet_id,
            "timestamp": packet_data.get("timestamp", time.time()),
            "threat_score": round(threat_score, 4),
            "risk_level": risk_level,
            "ensemble_confidence": round(ml_score, 4), # Raw ML Confidence
            "individual_model_predictions": model_preds,
            "shap_summary": shap_summary,
            "processing_latency_ms": round(latency_ms, 2),
            "detected_behavior_tags": combined_tags,
            "source_ip": src_ip,
            
            # Intel Metadata
            "intel_match": intel_data is not None,
            "intel_reputation_score": intel_data["reputation_score"] if intel_data else 0.0,
            "threat_feed_source": intel_data["threat_feed_source"] if intel_data else "None",
            "known_attack_family": intel_data["known_attack_family"] if intel_data else "None"
        }
        
        await manager.broadcast("ai_response", payload)
        
        # 7. Pass payload to Response Engine
        await response_engine.evaluate_threat(payload)
        
        # Output warning logs for critical threats
        if risk_level in ["High", "Critical"]:
            logger.warning(f"High Threat Detected: {payload['risk_level']} (Score: {payload['threat_score']}) from {packet_data.get('source_ip')}")

# Instantiate global detector engine
detector_engine = DetectorEngine()
