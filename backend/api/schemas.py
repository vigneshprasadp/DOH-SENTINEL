from pydantic import BaseModel
from typing import List, Dict, Any

class PredictionInput(BaseModel):
    features: List[float]

class ModelPrediction(BaseModel):
    prediction: int
    confidence: float

class PredictionResponse(BaseModel):
    ensemble_prediction: int
    ensemble_confidence: float
    individual_predictions: Dict[str, ModelPrediction]
    shap_explanation: Dict[str, float]
    is_malicious: bool
    risk_score: float
