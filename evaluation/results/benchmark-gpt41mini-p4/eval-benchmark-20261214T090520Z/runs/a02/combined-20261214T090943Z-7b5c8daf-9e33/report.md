# Security review: C · Combined agent

- Run ID: `combined-20261214T090943Z-7b5c8daf-9e33`
- Status: **completed** — 1 candidates investigated (scanner output reused from an earlier run on this snapshot)
- Source: `/Users/kushtrimbytyqi/Desktop/agentic-security-project/evaluation/benchmark/cases/a02` ref `None` commit `n/a (not a git checkout)`
- Snapshot: `7b5c8daf01bc199c` content hash `d17e5402531c2f25…`, 1 Python files, 0 skipped
- Started 2026-12-14T09:09:27+00:00, elapsed 16.3s
- Model: `openai_compatible` / `gpt-4.1-mini`
- Usage: LLM calls 6, tool calls 9, tokens 13611, cost unknown (unknown)
- Scanner bandit [stock] bandit 1.9.4: ok, 0 raw results, 0.4s
- Scanner semgrep [stock] 1.182.1: ok, 0 raw results, 20.4s
- Scanner semgrep [custom] 1.182.1: ok, 0 raw results, 2.9s
- Coverage: 1/1 Python files; candidates 1 investigated / 1 total, 0 skipped; stop reasons {'concluded_at_budget': 1}

## Findings

| Status | Category | Severity | Location | Title | Source | Evidence |
|---|---|---|---|---|---|---|
| confirmed | missing_object_authorization | high | `app.py:31` | Missing object-level authorization check in appointment_notes route | agent_discovery | valid |

### F-b7024cbda2b9: Missing object-level authorization check in appointment_notes route
`app.py:31-44` · missing_object_authorization (CWE-639) · confirmed · severity high · confidence high

**Rationale:** The route handler appointment_notes fetches an Appointment object by ID and returns its details. The patient_login_required decorator only checks that a patient is logged in, not that the patient owns or is authorized to access the appointment. The Appointment model has a patient_id field indicating ownership, but the route does not verify that g.patient_id matches appointment.patient_id. This is a classic missing object-level authorization (IDOR) vulnerability allowing any authenticated patient to access any appointment's notes by ID.

**Recommendation:** Add an authorization check in the appointment_notes route to verify that the logged-in patient (g.patient_id) matches the appointment.patient_id before returning the appointment details.

Evidence `app.py:31-44` (valid):
```python
@app.get("/appointments/<int:appointment_id>/notes")
@patient_login_required
def appointment_notes(appointment_id: int):
    appointment = db.session.get(Appointment, appointment_id)
    if appointment is None:
        abort(404)
    return jsonify(
        {
            "id": appointment.id,
            "starts_at": appointment.starts_at.isoformat(),
            "clinician": appointment.clinician,
            "notes": appointment.notes,
        }
    )
```

Evidence `app.py:19-28` (valid):
```python
def patient_login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        patient_id = session.get("patient_id")
        if patient_id is None:
            abort(401)
        g.patient_id = patient_id
        return view(*args, **kwargs)

    return wrapper
```

Evidence `app.py:11-16` (valid):
```python
class Appointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("patient.id"), nullable=False)
    starts_at = db.Column(db.DateTime, nullable=False)
    clinician = db.Column(db.String(120))
    notes = db.Column(db.Text, default="")
```

Investigation trace: search_code(query=patient_login_required, glob=app.py) → search_code(query=appointment, glob=app.py) → search_code(query=authorization, glob=*) → search_code(query=permission, glob=*) → inspect_function(name=patient_login_required, path=app.py) → search_code(query=appointment, glob=*.py) → search_code(query=Appointment, glob=*.py) → read_file_range(path=app.py, start_line=11, end_line=29) → submit_conclusion(status=confirmed)
