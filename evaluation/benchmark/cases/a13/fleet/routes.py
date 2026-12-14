from datetime import date
from decimal import Decimal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .dependencies import get_db, get_vehicle
from .models import ServiceRecord, Vehicle

router = APIRouter(prefix="/vehicles")


class ServiceRecordIn(BaseModel):
    performed_on: date
    mileage: int = Field(ge=0)
    description: str = ""
    cost: Decimal | None = None


@router.post("/{vehicle_id}/service-records", status_code=201)
def add_service_record(
    record: ServiceRecordIn,
    vehicle: Vehicle = Depends(get_vehicle),
    db: Session = Depends(get_db),
):
    entry = ServiceRecord(vehicle_id=vehicle.id, **record.dict())
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "vehicle_id": vehicle.id, "performed_on": entry.performed_on}
