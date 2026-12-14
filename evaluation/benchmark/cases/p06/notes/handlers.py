from aiohttp import web

from .blobs import duplicate_attachment

routes = web.RouteTableDef()


@routes.post(r"/notebooks/{notebook_id:\d+}/attachments/copy")
async def copy_attachment(request: web.Request) -> web.Response:
    body = await request.json()
    notebook_id = request.match_info["notebook_id"]
    new_name = duplicate_attachment(notebook_id, body["source"], body["target"])
    return web.json_response({"name": new_name})
