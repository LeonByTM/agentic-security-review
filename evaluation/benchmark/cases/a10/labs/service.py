from .policy import can_view_result
from .repository import CareTeamDirectory, LabResult, LabResultRepository


class ResultNotFound(Exception):
    pass


class LabResultService:
    def __init__(self, results: LabResultRepository, care_teams: CareTeamDirectory):
        self.results = results
        self.care_teams = care_teams

    def get_result(self, current_user, result_id: int) -> LabResult:
        result = self.results.get(result_id)
        if result is None or not can_view_result(current_user, result, self.care_teams):
            raise ResultNotFound(result_id)
        return result
