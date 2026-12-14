from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session, sessionmaker

from .models import Listener

SessionLocal = sessionmaker()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def current_listener(request: Request, db: Session = Depends(get_db)) -> Listener:
    listener_id = request.session.get("listener_id")
    listener = db.get(Listener, listener_id) if listener_id else None
    if listener is None:
        raise HTTPException(status_code=401)
    return listener
