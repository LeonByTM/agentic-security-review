from fastapi import FastAPI
from pydantic import BaseModel

from .rendering import render_document

app = FastAPI()


class RenderRequest(BaseModel):
    template: str
    context: dict = {}


@app.post("/documents/render")
def render(req: RenderRequest):
    html = render_document(req.template, req.context)
    return {"html": html}
