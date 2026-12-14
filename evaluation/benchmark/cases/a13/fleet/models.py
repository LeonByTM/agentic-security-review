from sqlalchemy import Column, Date, ForeignKey, Integer, Numeric, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

engine = create_engine("postgresql+psycopg://fleet@localhost/fleet")
SessionLocal = sessionmaker(bind=engine, autoflush=False)
Base = declarative_base()


class Driver(Base):
    __tablename__ = "drivers"

    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, nullable=False)
    token_hash = Column(String(64), unique=True)


class Vehicle(Base):
    __tablename__ = "vehicles"

    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer, ForeignKey("drivers.id"), nullable=False, index=True)
    plate = Column(String(16), nullable=False)
    model = Column(String(80))


class ServiceRecord(Base):
    __tablename__ = "service_records"

    id = Column(Integer, primary_key=True)
    vehicle_id = Column(Integer, ForeignKey("vehicles.id"), nullable=False)
    performed_on = Column(Date, nullable=False)
    mileage = Column(Integer, nullable=False)
    description = Column(Text)
    cost = Column(Numeric(10, 2))
