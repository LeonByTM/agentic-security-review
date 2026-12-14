from datetime import date

from ..models import Contract
from .base import TenantRepository


class ContractRepository(TenantRepository):
    model = Contract

    def expiring_before(self, day: date):
        stmt = self._query().where(Contract.ends_on < day).order_by(Contract.ends_on)
        return self.session.execute(stmt).scalars().all()
