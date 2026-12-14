"""Invoice export (TEST PR for SEC-015: contains a deliberately planted command-injection bug)."""
import subprocess


def export_invoice_pdf(invoice_id: str, out_dir: str) -> str:
    """Render an invoice to PDF with an external tool. `invoice_id` comes from the request."""
    target = f"{out_dir}/invoice-{invoice_id}.pdf"
    subprocess.run(f"wkhtmltopdf http://localhost:5000/invoices/{invoice_id} {target}", shell=True, check=True)
    return target
