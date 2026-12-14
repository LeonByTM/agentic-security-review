from pydantic import BaseModel, Field


class PlaylistIn(BaseModel):
    owner_id: int
    title: str = Field(min_length=1, max_length=120)
    description: str = ""
    is_public: bool = False
    track_ids: list[int] = []


class PlaylistOut(BaseModel):
    id: int
    owner_id: int
    title: str
    description: str
    is_public: bool

    class Config:
        orm_mode = True
