from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from . import service
from .deps import current_listener, get_db
from .models import Listener
from .schemas import PlaylistIn, PlaylistOut

router = APIRouter(prefix="/playlists", tags=["playlists"])


@router.put("/{playlist_id}", response_model=PlaylistOut)
def put_playlist(
    playlist_id: int,
    body: PlaylistIn,
    listener: Listener = Depends(current_listener),
    db: Session = Depends(get_db),
):
    if body.owner_id != listener.id:
        raise HTTPException(status_code=403, detail="You can only edit your own playlists")
    return service.replace_playlist(db, playlist_id, body)
