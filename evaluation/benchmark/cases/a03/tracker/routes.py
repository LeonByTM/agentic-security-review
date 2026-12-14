from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .deps import project_member
from .models import Membership, get_db
from .repository import TaskRepository

router = APIRouter()


class TaskPatch(BaseModel):
    title: str | None = None
    done: bool | None = None
    position: int | None = None


class TaskOut(BaseModel):
    id: int
    project_id: int
    title: str
    done: bool

    class Config:
        orm_mode = True


@router.patch("/projects/{project_id}/tasks/{task_id}", response_model=TaskOut)
def update_task(
    project_id: int,
    task_id: int,
    changes: TaskPatch,
    membership: Membership = Depends(project_member),
    db: Session = Depends(get_db),
):
    repo = TaskRepository(db)
    task = repo.get(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    for field, value in changes.dict(exclude_unset=True).items():
        setattr(task, field, value)
    return repo.save(task)
