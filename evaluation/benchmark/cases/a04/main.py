import hashlib
from datetime import datetime

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text, create_engine, select
from sqlalchemy.orm import Session, declarative_base, sessionmaker

engine = create_engine("sqlite:///journal.db")
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()
app = FastAPI(title="Journal")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    api_key_hash = Column(String(64), unique=True, nullable=False)


class Entry(Base):
    __tablename__ = "entries"

    id = Column(Integer, primary_key=True)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    title = Column(String(200), nullable=False)
    body = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.utcnow)


class EntryOut(BaseModel):
    id: int
    title: str
    body: str
    created_at: datetime

    class Config:
        orm_mode = True


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def current_user(x_api_key: str = Header(...), db: Session = Depends(get_db)) -> User:
    user = db.execute(select(User).where(User.api_key_hash == hash_key(x_api_key))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=401, detail="Unknown API key")
    return user


@app.get("/entries/{entry_id}", response_model=EntryOut)
def read_entry(entry_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = select(Entry).where(Entry.id == entry_id, Entry.author_id == user.id)
    entry = db.execute(stmt).scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=404, detail="Entry not found")
    return entry
