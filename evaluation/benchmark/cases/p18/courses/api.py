from fastapi import FastAPI, File, UploadFile

from .importer import import_course_package

app = FastAPI()


@app.post("/courses/{course_id}/package")
async def upload_package(course_id: int, package: UploadFile = File(...)):
    files = import_course_package(course_id, package.file)
    return {"course_id": course_id, "files": files}
