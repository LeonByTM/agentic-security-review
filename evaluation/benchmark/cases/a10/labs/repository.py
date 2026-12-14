from dataclasses import dataclass
from datetime import datetime


@dataclass
class LabResult:
    id: int
    patient_id: int
    test_code: str
    value: str
    unit: str
    reported_at: datetime


class LabResultRepository:
    def __init__(self, pool):
        self.pool = pool

    def get(self, result_id: int) -> LabResult | None:
        with self.pool.connection() as conn:
            row = conn.execute(
                "SELECT id, patient_id, test_code, value, unit, reported_at FROM lab_results WHERE id = %s",
                (result_id,),
            ).fetchone()
        return LabResult(*row) if row else None


class CareTeamDirectory:
    def __init__(self, pool):
        self.pool = pool

    def patients_for(self, clinician_id: int) -> set[int]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT patient_id FROM care_team_members WHERE clinician_id = %s AND ended_at IS NULL",
                (clinician_id,),
            ).fetchall()
        return {r[0] for r in rows}
