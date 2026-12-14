from sqlalchemy.orm import Session

from .models import Task


class TaskRepository:
    def __init__(self, db: Session):
        self.db = db

    def list_for_project(self, project_id: int) -> list[Task]:
        return (
            self.db.query(Task)
            .filter(Task.project_id == project_id)
            .order_by(Task.position)
            .all()
        )

    def get(self, task_id: int) -> Task | None:
        return self.db.get(Task, task_id)

    def save(self, task: Task) -> Task:
        self.db.add(task)
        self.db.commit()
        self.db.refresh(task)
        return task
