from .repository import CareTeamDirectory, LabResult


def can_view_result(user, result: LabResult, care_teams: CareTeamDirectory) -> bool:
    if user.role == "patient":
        return result.patient_id == user.patient_id
    if user.role == "clinician":
        return result.patient_id in care_teams.patients_for(user.id)
    return False
