import os
import uuid

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()

SCRATCH_DIR = "/var/tmp/transcoder"


class CancelRequest(BaseModel):
    job_id: str


@app.post("/jobs/cancel")
def cancel_job(req: CancelRequest):
    try:
        job = uuid.UUID(req.job_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="job_id must be a UUID")
    partial = os.path.join(SCRATCH_DIR, f"{job.hex}.part")
    if os.path.exists(partial):
        os.unlink(partial)
    return {"cancelled": str(job)}
