"""Synthetic invoice application used as a demonstration target.

This code is never executed by the security agent; it is analyzed as text only.
"""

from flask import Flask

app = Flask(__name__)
app.config["UPLOAD_ROOT"] = "/srv/invoice-app/data"

from . import routes_files, routes_invoices  # noqa: E402,F401
