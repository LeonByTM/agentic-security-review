from sqlalchemy import Boolean, Column, ForeignKey, Integer, String, Table, Text
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

playlist_tracks = Table(
    "playlist_tracks",
    Base.metadata,
    Column("playlist_id", ForeignKey("playlists.id"), primary_key=True),
    Column("track_id", ForeignKey("tracks.id"), primary_key=True),
)


class Listener(Base):
    __tablename__ = "listeners"

    id = Column(Integer, primary_key=True)
    handle = Column(String(40), unique=True, nullable=False)


class Track(Base):
    __tablename__ = "tracks"

    id = Column(Integer, primary_key=True)
    title = Column(String(200), nullable=False)


class Playlist(Base):
    __tablename__ = "playlists"

    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer, ForeignKey("listeners.id"), nullable=False)
    title = Column(String(120), nullable=False)
    description = Column(Text, default="")
    is_public = Column(Boolean, default=False)
    tracks = relationship(Track, secondary=playlist_tracks)
