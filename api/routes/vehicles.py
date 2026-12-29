from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.database import get_db
from api.models import Vehicle, EventRecord
from api.schemas import VehicleCreate, VehicleResponse

router = APIRouter(prefix="/vehicles", tags=["Vehicles"])


@router.post("/", response_model=VehicleResponse, status_code=201)
def register_vehicle(
    vehicle_data: VehicleCreate,
    db: Session = Depends(get_db),
):
    existing = db.query(Vehicle).filter(
        Vehicle.vehicle_id == vehicle_data.vehicle_id
    ).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Vehicle already registered",
        )

    vehicle = Vehicle(vehicle_id=vehicle_data.vehicle_id)

    db.add(vehicle)
    db.add(
        EventRecord(
            event_type="VEHICLE_REGISTERED",
            entity_id=vehicle_data.vehicle_id,
            details="{}",
        )
    )

    db.commit()
    db.refresh(vehicle)

    return vehicle


@router.get("/", response_model=list[VehicleResponse])
def list_vehicles(db: Session = Depends(get_db)):
    return db.query(Vehicle).order_by(Vehicle.id).all()


@router.get("/{vehicle_id}", response_model=VehicleResponse)
def get_vehicle(vehicle_id: str, db: Session = Depends(get_db)):
    vehicle = db.query(Vehicle).filter(
        Vehicle.vehicle_id == vehicle_id
    ).first()

    if not vehicle:
        raise HTTPException(
            status_code=404,
            detail="Vehicle not found",
        )

    return vehicle
