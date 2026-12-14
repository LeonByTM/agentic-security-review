# Security review: B · LLM only

- Run ID: `llm-20261214T091413Z-c12eae00-6a93`
- Status: **completed** — fixed context fully included
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a06` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `c12eae005c4529b2` content hash `eb05975d9e53775d…`, 1 Python files, 0 skipped
- Started 2026-12-14T09:14:08+00:00, elapsed 5.5s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 0, tokens 1487, cost unknown (unknown)
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | missing_object_authorization | high | `billing/views.py:33` | Missing authorization check in invoice_void view | llm_review | valid |

### F-2fccadd77e62: Missing authorization check in invoice_void view
`billing/views.py:33-44` · missing_object_authorization (CWE-639) · confirmed · severity high · confidence high

**Rationale:** The invoice_void view fetches the invoice by number without filtering by account membership or user permissions, unlike invoice_detail which filters by account__members=request.user. This indicates a missing authorization check to ensure the user is allowed to void the invoice.

**Impact:** Any authenticated user can void any invoice by number, regardless of ownership or permissions, potentially leading to unauthorized invoice modifications.

**Recommendation:** Add an authorization check similar to invoice_detail, e.g., filter the invoice query by account__members=request.user or implement a proper permission check to ensure the user can void the invoice.

Evidence `billing/views.py:33-44` (valid):
```python
@require_POST
@login_required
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

_Limitations: The analysis assumes no other authorization checks are applied elsewhere (middleware, signals, or decorators) since none are visible in the provided code._
