from fastapi import HTTPException
from sqlalchemy.orm import Session

from .models import Playlist, Track
from .schemas import PlaylistIn


def replace_playlist(db: Session, playlist_id: int, data: PlaylistIn) -> Playlist:
    playlist = db.get(Playlist, playlist_id)
    if playlist is None:
        raise HTTPException(status_code=404, detail="Playlist not found")
    for field, value in data.dict(exclude={"track_ids"}).items():
        setattr(playlist, field, value)
    playlist.tracks = db.query(Track).filter(Track.id.in_(data.track_ids)).all()
    db.commit()
    db.refresh(playlist)
    return playlist
