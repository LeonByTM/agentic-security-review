import falcon

from .service import LabResultService, ResultNotFound


class LabResultResource:
    def __init__(self, service: LabResultService):
        self.service = service

    def on_get(self, req: falcon.Request, resp: falcon.Response, result_id: int):
        user = req.context.user
        if user is None:
            raise falcon.HTTPUnauthorized()
        try:
            result = self.service.get_result(user, result_id)
        except ResultNotFound:
            raise falcon.HTTPNotFound()
        resp.media = {
            "id": result.id,
            "test": result.test_code,
            "value": result.value,
            "unit": result.unit,
            "reported_at": result.reported_at.isoformat(),
        }


def register(app: falcon.App, service: LabResultService) -> None:
    app.add_route("/lab-results/{result_id:int}", LabResultResource(service))
