"""
api/routes/simulation.py

API routes for controlling the DoH Sentinel Attack Simulation Engine.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from core.attack_simulator import simulation_engine

router = APIRouter()

class SimulationStartRequest(BaseModel):
    scenario: str
    intensity: str = "medium"

@router.post("/start")
async def start_simulation(request: SimulationStartRequest):
    valid_scenarios = ["benign_traffic", "stealth_mode", "burst_attack", "slow_exfiltration"]
    if request.scenario not in valid_scenarios:
        raise HTTPException(status_code=400, detail="Invalid scenario name.")
        
    sim_id = simulation_engine.start_scenario(request.scenario, request.intensity)
    return {"status": "started", "simulation_id": sim_id, "scenario": request.scenario}

@router.post("/stop")
async def stop_simulation():
    simulation_engine.stop_scenario()
    return {"status": "stopped"}

@router.get("/status")
async def simulation_status():
    is_running = simulation_engine.current_task is not None and not simulation_engine.current_task.done()
    return {
        "is_running": is_running,
        "scenario": simulation_engine.scenario_name if is_running else None,
        "simulation_id": simulation_engine.active_simulation_id if is_running else None,
        "intensity": simulation_engine.intensity if is_running else None
    }
