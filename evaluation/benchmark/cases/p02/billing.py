import os

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse

app = FastAPI()

INVOICE_ROOT = "/srv/billing/invoices"


@app.get("/invoices/download")
def download_invoice(file: str = Query(...)):
    full_path = os.path.normpath(os.path.join(INVOICE_ROOT, file))
    if not full_path.startswith(INVOICE_ROOT):
        raise HTTPException(status_code=400, detail="invalid file")
    if not os.path.isfile(full_path):
        raise HTTPException(status_code=404)
    return FileResponse(full_path, media_type="application/pdf")
