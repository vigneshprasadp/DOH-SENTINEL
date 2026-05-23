from fastapi import APIRouter, HTTPException
from backend.api.schemas import PredictionInput, PredictionResponse
from backend.core.detector import DoHDetector

router = APIRouter()
detector = DoHDetector()

@router.post("/predict", response_model=PredictionResponse)
async def predict(input: PredictionInput):
    if len(input.features) != len(detector.feature_names):
        raise HTTPException(status_code=400, detail=f"Expected {len(detector.feature_names)} features")
    result = detector.predict(input.features)
    return result
