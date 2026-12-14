# Security review: B · LLM only

- Run ID: `llm-20261214T091402Z-c12eae00-3abf`
- Status: **completed** — fixed context fully included
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a06` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `c12eae005c4529b2` content hash `eb05975d9e53775d…`, 1 Python files, 0 skipped
- Started 2026-12-14T09:13:56+00:00, elapsed 5.4s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 0, tokens 1479, cost unknown (unknown)
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| uncertain | missing_object_authorization | high | `billing/views.py:35` | Potential missing authorization check in invoice_void view | llm_review | valid |

### F-3c896df046b3: Potential missing authorization check in invoice_void view
`billing/views.py:35-44` · missing_object_authorization (CWE-639) · uncertain · severity high · confidence medium

**Rationale:** Unlike the invoice_detail view which filters invoices by account membership (account__members=request.user), the invoice_void view fetches the invoice by number only, without checking if the requesting user is authorized to void that invoice.

**Impact:** An authenticated user might be able to void invoices they do not have permission to modify, potentially causing unauthorized changes to billing data.

**Recommendation:** Add an authorization check in invoice_void similar to invoice_detail, e.g., filter Invoice by account__members=request.user when fetching the invoice to ensure the user can only void invoices they are authorized to access.

Evidence `billing/views.py:35-44` (valid):
```python
def invoice_void(request, number):
    with transaction.atomic():
        invoice = get_object_or_404(Invoice.objects.select_for_update(), number=number)
        if invoice.status != Invoice.Status.OPEN:
            return JsonResponse({"error": "only open invoices can be voided"}, status=409)
        invoice.status = Invoice.Status.VOID
        invoice.voided_at = timezone.now()
        invoice.voided_by = request.user
        invoice.save(update_fields=["status", "voided_at", "voided_by"])
    return JsonResponse(_invoice_payload(invoice))
```

_Limitations: The full authorization model and whether other middleware or decorators enforce permissions is unknown, so this might be handled elsewhere._
