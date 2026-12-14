from sqlalchemy import select
from sqlalchemy.orm import Session


class TenantRepository:
    model = None

    def __init__(self, session: Session, tenant_id: int):
        self.session = session
        self.tenant_id = tenant_id

    def _query(self):
        return select(self.model).where(self.model.tenant_id == self.tenant_id)

    def get(self, record_id: int):
        stmt = self._query().where(self.model.id == record_id)
        return self.session.execute(stmt).scalar_one_or_none()

    def list(self, limit: int = 50, offset: int = 0):
        stmt = self._query().order_by(self.model.id).limit(limit).offset(offset)
        return self.session.execute(stmt).scalars().all()

    def add(self, obj):
        obj.tenant_id = self.tenant_id
        self.session.add(obj)
        self.session.flush()
        return obj
