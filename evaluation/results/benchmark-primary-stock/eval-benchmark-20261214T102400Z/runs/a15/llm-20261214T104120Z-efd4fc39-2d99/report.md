# Security review: B · LLM only

- Run ID: `llm-20261214T104120Z-efd4fc39-2d99`
- Status: **completed** — fixed context fully included
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a15` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `efd4fc3950b490cc` content hash `85e542d3d4d54984…`, 1 Python files, 0 skipped
- Started 2026-12-14T10:41:13+00:00, elapsed 6.8s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 1, tool calls 0, tokens 1715, cost unknown (unknown)
- Coverage: 1/1 Python files; candidates 0 investigated / 0 total, 0 skipped

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | missing_object_authorization | high | `shipments.py:31` | Missing authorization check on shipment access | llm_review | valid |

### F-ba426bbf7718: Missing authorization check on shipment access
`shipments.py:31-53` · missing_object_authorization (CWE-639) · confirmed · severity high · confidence high

**Rationale:** The get_tracking method queries the shipments table by shipment_id without verifying that the shipment belongs to the current_user's company or that the user is authorized to view it. The current_user parameter is passed but not used for authorization checks.

**Impact:** Any authenticated user can access shipment details and events for any shipment ID, potentially exposing sensitive shipment information across companies.

**Recommendation:** Add an authorization check in get_tracking to ensure the shipment belongs to the current_user's company_id or that the user has permission to access it. For example, modify the SQL query to include a company_id filter or perform a separate ownership check before returning shipment data.

Evidence `shipments.py:31-53` (valid):
```python
def get_tracking(self, current_user: CurrentUser, shipment_id: int) -> dict:
    with self.conn.cursor() as cur:
        cur.execute(
            "SELECT id, reference, destination, status, eta FROM shipments WHERE id = %s",
            (shipment_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise ShipmentNotFound(shipment_id)
        cur.execute(
            "SELECT occurred_at, location, description FROM shipment_events "
            "WHERE shipment_id = %s ORDER BY occurred_at",
            (shipment_id,),
        )
        events = cur.fetchall()
    return {
        "id": row[0],
        "reference": row[1],
        "destination": row[2],
        "status": row[3],
        "eta": row[4].isoformat() if isinstance(row[4], datetime) else None,
        "events": [{"at": e[0].isoformat(), "location": e[1], "description": e[2]} for e in events],
    }
```

_Limitations: The analysis is limited to the provided code snippet. If authorization checks are performed elsewhere (e.g., middleware, decorators, or database row-level security), this may mitigate the issue but is not visible here._
