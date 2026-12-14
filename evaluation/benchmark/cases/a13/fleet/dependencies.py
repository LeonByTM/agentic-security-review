import hashlib

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Driver, SessionLocal, Vehicle

bearer = HTTPBearer()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_driver(
    creds: HTTPAuthorizationCredentials = Depends(bearer), db: Session = Depends(get_db)
) -> Driver:
    digest = hashlib.sha256(creds.credentials.encode()).hexdigest()
    driver = db.execute(select(Driver).where(Driver.token_hash == digest)).scalar_one_or_none()
    if driver is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED)
    return driver


def get_vehicle(
    vehicle_id: int,
    driver: Driver = Depends(get_current_driver),
    db: Session = Depends(get_db),
) -> Vehicle:
    stmt = select(Vehicle).where(Vehicle.id == vehicle_id, Vehicle.owner_id == driver.id)
    vehicle = db.execute(stmt).scalar_one_or_none()
    if vehicle is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vehicle not found")
    return vehicle
