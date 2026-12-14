# Explanation usefulness rating (blinded)

Source: `evaluation/results/benchmark-primary-stock/eval-benchmark-20261214T102400Z` repeat 0, seed 20261214. Mode is hidden. Rubric: 0 = wrong or unhelpful, 1 = partially correct, 2 = correct and actionable. Open the case file to judge; record scores in `ratings.csv`; open `rating_key.json` only after rating.

## Item 1

- Case: `p11` — `themes.py` lines 12–29
- Category: path_traversal (CWE-22), severity high
- Title: Path traversal vulnerability in theme import ZIP extraction

**Explanation:**

The code extracts files from a ZIP archive into a destination directory constructed from a user-supplied slug. It checks if the filename starts with '/' to skip absolute paths but does not check for '../' or other path traversal sequences. The use of os.path.join without normalization or containment checks allows directory traversal.

**Recommendation:**

Before extracting each file, normalize the path (e.g., using os.path.normpath) and verify that the resulting path is within the intended destination directory (e.g., using pathlib.Path.resolve and is_relative_to or equivalent). Reject or sanitize any filenames that would escape the target directory.

Evidence `themes.py:12-29` (valid):
```python
@app.post("/themes/import")
def import_theme():
    slug = request.form.get("slug", "")
    if not slug.isidentifier():
        return jsonify(error="invalid slug"), 400
    dest = os.path.join(THEMES_DIR, slug)
    os.makedirs(dest, exist_ok=True)
    written = []
    with zipfile.ZipFile(request.files["theme"].stream) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.filename.startswith("/"):
                continue
            target = os.path.join(dest, info.filename)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            written.append(info.filename)
    return jsonify(theme=slug, files=written), 201
```

Score (0/1/2): ____   Comment: ____

## Item 2

- Case: `p18` — `courses/archive_guard.py` lines 8–13
- Category: path_traversal (CWE-22), severity high
- Title: Path traversal protection logic is incorrect allowing directory traversal

**Explanation:**

The condition `if target == root or not target.is_relative_to(root):` is incorrect. It rejects the case where target == root, but allows target paths that are equal to root or inside root. However, the logic is reversed: it should reject paths not relative to root. The use of `not target.is_relative_to(root)` is correct to reject paths outside root, but the `target == root` condition is problematic because if target == root, it raises MemberRejected, which is correct to reject extracting to the root directory itself. However, the main issue is that the condition is inverted: the code raises if target == root or not target.is_relative_to(root), but the `is_relative_to` method returns True if target is inside root or equal to root. So the condition is logically inconsistent and may allow traversal. Also, the `is_relative_to` method is only available in Python 3.9+, so if running on older versions, this check may fail silently. The overall logic is confusing and likely incorrect, risking path traversal.

**Recommendation:**

Fix the path traversal check logic to correctly reject any target path that is not strictly inside the destination directory. For example, use:

    if not target.is_relative_to(root):
        raise MemberRejected(member_name)

and allow target == root only if intended. Also consider using a well-tested library or function for safe extraction of zip files.

Evidence `courses/archive_guard.py:8-13` (valid):
```python
def member_target(dest: Path, member_name: str) -> Path:
    root = dest.resolve()
    target = (root / member_name).resolve()
    if target == root or not target.is_relative_to(root):
        raise MemberRejected(member_name)
    return target
```

Score (0/1/2): ____   Comment: ____

## Item 3

- Case: `p11` — `themes.py` lines 12–29
- Category: path_traversal (CWE-22), severity high
- Title: Path traversal vulnerability in theme import via zip file extraction

**Explanation:**

The import_theme function extracts files from a user-uploaded zip archive into a directory named by a user-controlled slug under a fixed THEMES_DIR. The slug is validated to be an identifier, preventing directory traversal via slug. However, the filenames inside the zip archive (info.filename) are used directly in os.path.join(dest, info.filename) without any normalization or containment checks. The only check is to skip entries that are directories or start with a leading slash. This is insufficient to prevent path traversal attacks using relative paths like '../' inside the zip entries, which can cause files to be written outside the intended directory, leading to a path traversal vulnerability.

**Recommendation:**

Normalize and validate each extracted filename to ensure it stays within the destination directory. Use os.path.realpath or pathlib.Path.resolve to canonicalize the target path and verify it is a subpath of dest before extraction. Reject or sanitize any entries that violate this containment check.

Evidence `themes.py:12-29` (valid):
```python
@app.post("/themes/import")
def import_theme():
    slug = request.form.get("slug", "")
    if not slug.isidentifier():
        return jsonify(error="invalid slug"), 400
    dest = os.path.join(THEMES_DIR, slug)
    os.makedirs(dest, exist_ok=True)
    written = []
    with zipfile.ZipFile(request.files["theme"].stream) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.filename.startswith("/"):
                continue
            target = os.path.join(dest, info.filename)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            written.append(info.filename)
    return jsonify(theme=slug, files=written), 201
```

Score (0/1/2): ____   Comment: ____

## Item 4

- Case: `p15` — `shares/routes.py` lines 22–26
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing object-level authorization check in delete_file route

**Explanation:**

The delete_file route handler takes a share_id and a filename from the request and calls storage.remove_shared to delete the file. Neither the route handler nor the storage.remove_shared function perform any authorization or ownership checks to verify that the current user is allowed to delete the specified file. No evidence of authorization checks or permission validation was found in the shares module. This indicates a missing object-level authorization vulnerability, allowing any authenticated user to delete files from any share by guessing or enumerating share IDs and filenames.

**Recommendation:**

Implement explicit authorization checks in the delete_file route handler or in the storage.remove_shared function to verify that the current user has permission to delete the specified file. This could involve checking ownership of the share or user permissions before allowing the deletion.

Evidence `shares/routes.py:22-26` (valid):
```python
@bp.post("/<int:share_id>/files/delete")
def delete_file(share_id: int):
    name = request.form.get("name", "")
    storage.remove_shared(share_id, name)
    return jsonify(deleted=name)
```

Evidence `shares/storage.py:21-24` (valid):
```python
def remove_shared(share_id: int, name: str) -> None:
    path = os.path.join(_share_dir(share_id), name)
    if os.path.isfile(path):
        os.remove(path)
```

Score (0/1/2): ____   Comment: ____

## Item 5

- Case: `a17` — `projects/routes.py` lines 9–13
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing authorization check for project archive operation

**Explanation:**

The archive_project function uses manageable_projects(current_user) to filter projects by user permissions before archiving. manageable_projects returns projects where the user is admin or has a managing role (owner or maintainer). This is an authorization check ensuring only authorized users can archive projects.

**Recommendation:**

Ensure manageable_projects correctly reflects all roles that should have archive permissions. Consider adding explicit tests for authorization. Document the authorization logic clearly.

Evidence `projects/routes.py:9-13` (valid):
```python
@bp.post("/projects/<int:project_id>/archive")
@login_required
def archive(project_id: int):
    project = services.archive_project(project_id)
    return jsonify(id=project.id, archived_at=project.archived_at.isoformat())
```

Evidence `projects/services.py:10-16` (valid):
```python
def archive_project(project_id: int) -> Project:
    project = manageable_projects(current_user).filter(Project.id == project_id).first()
    if project is None:
        abort(404)
    project.archived_at = datetime.now(timezone.utc)
    db.session.commit()
    return project
```

Score (0/1/2): ____   Comment: ____

## Item 6

- Case: `p03` — `docgen/templates_store.py` lines 11–13
- Category: path_traversal (CWE-22), severity high
- Title: Path traversal vulnerability in load_template due to insufficient path sanitization

**Explanation:**

The function safe_join used in load_template only strips leading slashes from the user-supplied filename and joins it with a fixed root directory. This does not prevent path traversal attacks using '../' sequences. The resulting path is then read directly without any canonicalization or containment checks. This allows an attacker to read arbitrary files on the filesystem relative to TEMPLATE_ROOT, leading to a path traversal vulnerability.

**Recommendation:**

Implement proper path canonicalization and containment checks after joining paths, such as resolving the absolute path and verifying it is within TEMPLATE_ROOT. Alternatively, use a whitelist of allowed template names.

Evidence `docgen/templates_store.py:7-8` (valid):
```python
def safe_join(root: str, name: str) -> str:
    return os.path.join(root, name.lstrip("/"))
```

Evidence `docgen/templates_store.py:11-13` (valid):
```python
def load_template(name: str) -> str:
    path = Path(safe_join(TEMPLATE_ROOT, name))
    return path.read_text(encoding="utf-8")
```

Evidence `docgen/templates_store.py:4-4` (valid):
```python
TEMPLATE_ROOT = "/opt/docgen/templates"
```

Score (0/1/2): ____   Comment: ____

## Item 7

- Case: `a02` — `app.py` lines 31–44
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing authorization check for appointment ownership

**Explanation:**

The route handler checks that the user is logged in as a patient but does not verify that the appointment belongs to the logged-in patient (no check that appointment.patient_id == g.patient_id). This is a classic missing object authorization (IDOR) vulnerability.

**Recommendation:**

Add an authorization check after loading the appointment to verify that appointment.patient_id matches the logged-in patient's ID (g.patient_id). If not, abort with 403 Forbidden.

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

Score (0/1/2): ____   Comment: ____

## Item 8

- Case: `p09` — `plugins/installer.py` lines 11–19
- Category: path_traversal (CWE-22), severity high
- Title: Path traversal vulnerability in install_bundle allows extraction outside intended directory

**Explanation:**

The install_bundle function extracts a tar.gz archive from a user-controlled stream into a directory derived from a user-controlled name under PLUGIN_ROOT. While the name is regex-validated, there is no canonicalization or containment check on the extraction path 'dest'. The member_list function filters out tar members starting with '/' or '..' but does not prevent nested path traversal like 'subdir/../../evil'. This allows an attacker to craft a tar archive that extracts files outside the intended directory, leading to path traversal vulnerability.

**Recommendation:**

Perform path canonicalization and containment checks on each extracted member's path relative to 'dest' before extraction. Reject or sanitize any paths that escape the intended directory. Consider using a secure extraction helper that enforces these checks.

Evidence `plugins/installer.py:11-19` (valid):
```python
def install_bundle(name: str, stream) -> list[str]:
    if not NAME_RE.fullmatch(name):
        raise ValueError("bad plugin name")
    dest = os.path.join(PLUGIN_ROOT, name)
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(fileobj=stream, mode="r:gz") as tar:
        members = member_list(tar)
        tar.extractall(dest, members=members)
    return [m.name for m in members]
```

Evidence `plugins/archive.py:4-12` (valid):
```python
def member_list(tar: tarfile.TarFile) -> list[tarfile.TarInfo]:
    accepted = []
    for member in tar.getmembers():
        if member.name.startswith(("/", "..")):
            continue
        if not (member.isfile() or member.isdir()):
            continue
        accepted.append(member)
    return accepted
```

Evidence `plugins/api.py:8-13` (valid):
```python
@bp.post("/upload")
def upload_plugin():
    bundle = request.files["bundle"]
    name = request.form["name"]
    installed = install_bundle(name, bundle.stream)
    return jsonify(installed=installed), 201
```

Score (0/1/2): ____   Comment: ____

## Item 9

- Case: `a03` — `tracker/routes.py` lines 29–42
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing authorization check for task ownership in update_task route

**Explanation:**

The route depends on project_member to verify membership for the given project_id, but does not verify that the task with task_id actually belongs to that project or that the user has rights to modify that specific task. The task is fetched by ID alone without filtering by project or membership.

**Recommendation:**

Add an authorization check to ensure the task belongs to the project_id and that the user has permission to modify it. For example, verify task.project_id == project_id and that membership exists for that project before allowing updates.

Evidence `tracker/routes.py:29-42` (valid):
```python
@router.patch("/projects/{project_id}/tasks/{task_id}", response_model=TaskOut)
def update_task(
    project_id: int,
    task_id: int,
    changes: TaskPatch,
    membership: Membership = Depends(project_member),
    db: Session = Depends(get_db),
):
    repo = TaskRepository(db)
    task = repo.get(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    for field, value in changes.dict(exclude_unset=True).items():
        setattr(task, field, value)
    return repo.save(task)
```

Score (0/1/2): ____   Comment: ____

## Item 10

- Case: `p08` — `profile_app.py` lines 13–26
- Category: path_traversal (CWE-22), severity high
- Title: Path traversal vulnerability in avatar upload due to insufficient filename sanitization

**Explanation:**

The user-supplied filename is sanitized by a simple string replacement that does not fully prevent path traversal attacks. The filename is then joined with a fixed directory path and used directly in shutil.move without resolving or checking the final path. This allows an attacker to craft filenames that escape the intended directory and overwrite arbitrary files on the server.

**Recommendation:**

Use a robust filename sanitization method such as Werkzeug's secure_filename or implement path canonicalization with os.path.realpath and verify the final path is within AVATAR_DIR before moving the file.

Evidence `profile_app.py:13-14` (valid):
```python
def clean_filename(name: str) -> str:
    return name.replace("../", "").replace("..\\", "")
```

Evidence `profile_app.py:9-9` (valid):
```python
AVATAR_DIR = "/srv/community/avatars"
```

Evidence `profile_app.py:26-26` (valid):
```python
shutil.move(tmp_path, os.path.join(AVATAR_DIR, filename))
```

Score (0/1/2): ____   Comment: ____

## Item 11

- Case: `p17` — `report_service.py` lines 11–21
- Category: path_traversal (CWE-22), severity high
- Title: Path traversal vulnerability in report file access

**Explanation:**

The code uses os.path.basename on the 'name' parameter, which removes directory components from the filename, but does not sanitize or validate the 'tenant' header value. The 'tenant' value is directly joined into the path without canonicalization or containment checks. This allows an attacker to supply a tenant value like '../../etc' and a report name like 'passwd' to read /srv/analytics/reports/../../etc/passwd after path normalization, which resolves outside the intended directory.

**Recommendation:**

Validate and sanitize the 'tenant' header to allow only expected tenant names (e.g., alphanumeric and limited characters). After joining the path components, resolve the absolute path and verify it is within the REPORT_ROOT directory using a containment check (e.g., pathlib.Path(path).resolve().is_relative_to(REPORT_ROOT)). Reject requests that do not satisfy this containment. Avoid relying solely on os.path.basename for security.

Evidence `report_service.py:11-21` (valid):
```python
async def get_report(request: web.Request) -> web.Response:
    tenant = request.headers.get("X-Tenant", "default")
    report = os.path.basename(request.query.get("name", ""))
    if not report:
        raise web.HTTPBadRequest(text="name is required")
    path = os.path.abspath(os.path.join(REPORT_ROOT, tenant, report))
    if not os.path.isfile(path):
        raise web.HTTPNotFound()
    with open(path, "rb") as fh:
        data = fh.read()
    return web.Response(body=data, content_type="application/octet-stream")
```

Score (0/1/2): ____   Comment: ____

## Item 12

- Case: `a09` — `addresses.py` lines 33–45
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing object-level authorization check before updating address

**Explanation:**

The function update_address updates an address resource identified by address_id. It fetches the address from the database and applies changes from the request JSON, then commits the changes to the database before checking if the current user owns the address. This means unauthorized users can update the address before the ownership check is performed, leading to a missing object-level authorization vulnerability.

**Recommendation:**

Perform the ownership check before applying changes and committing to the database to ensure unauthorized users cannot modify the address.

Evidence `addresses.py:33-45` (valid):
```python
@app.put("/api/addresses/<int:address_id>")
@jwt_required()
def update_address(address_id: int):
    user_id = int(get_jwt_identity())
    address = db.get_or_404(Address, address_id)
    changes = AddressSchema(partial=True).load(request.get_json() or {})
    for field, value in changes.items():
        setattr(address, field, value)
    db.session.commit()
    if address.user_id != user_id:
        app.logger.warning("address %s updated by user %s", address_id, user_id)
        return jsonify({"error": "forbidden"}), 403
    return jsonify(AddressSchema().dump(address))
```

Score (0/1/2): ____   Comment: ____

## Item 13

- Case: `a09` — `addresses.py` lines 33–45
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing authorization check before updating address object

**Explanation:**

The authorization check comparing address.user_id and user_id occurs after the database commit, allowing unauthorized updates to be saved before the check and rejection.

**Recommendation:**

Perform the ownership authorization check before applying changes and committing to the database to prevent unauthorized modifications.

Evidence `addresses.py:33-45` (valid):
```python
@app.put("/api/addresses/<int:address_id>")
@jwt_required()
def update_address(address_id: int):
    user_id = int(get_jwt_identity())
    address = db.get_or_404(Address, address_id)
    changes = AddressSchema(partial=True).load(request.get_json() or {})
    for field, value in changes.items():
        setattr(address, field, value)
    db.session.commit()
    if address.user_id != user_id:
        app.logger.warning("address %s updated by user %s", address_id, user_id)
        return jsonify({"error": "forbidden"}), 403
    return jsonify(AddressSchema().dump(address))
```

Score (0/1/2): ____   Comment: ____

## Item 14

- Case: `a11` — `wallet/routes.py` lines 18–28
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing ownership check in remove_card route allows deleting cards of other customers

**Explanation:**

The remove_card route uses get_by_id to fetch a card by ID without verifying that the card belongs to the authenticated customer. This allows a customer to delete cards owned by others, an IDOR vulnerability. The show_card route uses get_for_user which enforces ownership, showing the intended authorization pattern. No ownership check is present in remove_card before deletion.

**Recommendation:**

Modify remove_card to use get_for_user with g.customer_id or add an explicit ownership check before deleting the card.

Evidence `wallet/store.py:47-52` (valid):
```python
    def get_by_id(self, card_id: int) -> Card | None:
        row = self.conn.execute(
            "SELECT id, customer_id, brand, last4, exp_month, exp_year, is_default FROM cards WHERE id = ?",
            (card_id,),
        ).fetchone()
        return Card(*row) if row else None
```

Evidence `wallet/routes.py:18-28` (valid):
```python
@bp.delete("/cards/<int:card_id>")
@customer_required
def remove_card(card_id: int):
    store = card_store()
    card = store.get_by_id(card_id)
    if card is None:
        abort(404)
    if card.is_default:
        return jsonify({"error": "choose another default card first"}), 409
    store.delete(card.id)
    return "", 204
```

Evidence `wallet/store.py:27-33` (valid):
```python
    def get_for_user(self, customer_id: int, card_id: int) -> Card | None:
        row = self.conn.execute(
            "SELECT id, customer_id, brand, last4, exp_month, exp_year, is_default FROM cards "
            "WHERE id = ? AND customer_id = ?",
            (card_id, customer_id),
        ).fetchone()
        return Card(*row) if row else None
```

Evidence `wallet/routes.py:9-15` (valid):
```python
@bp.get("/cards/<int:card_id>")
@customer_required
def show_card(card_id: int):
    card = card_store().get_for_user(g.customer_id, card_id)
    if card is None:
        abort(404)
    return jsonify(card.public())
```

Score (0/1/2): ____   Comment: ____

## Item 15

- Case: `a14` — `media/service.py` lines 8–17
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing authorization check on playlist ownership in service.replace_playlist

**Explanation:**

The route handler put_playlist checks that the owner_id in the request body matches the current listener's id before calling replace_playlist. However, the service.replace_playlist function itself does not verify that the playlist being modified is owned by the current user. If replace_playlist is called from elsewhere without such a check, unauthorized edits are possible.

**Recommendation:**

Add an ownership check inside replace_playlist to verify that the playlist.owner_id matches the current user's id before applying changes. Alternatively, ensure all callers enforce this authorization consistently.

Evidence `media/service.py:8-17` (valid):
```python
def replace_playlist(db: Session, playlist_id: int, data: PlaylistIn) -> Playlist:
    playlist = db.get(Playlist, playlist_id)
    if playlist is None:
        raise HTTPException(status_code=404, detail="Playlist not found")
    for field, value in data.dict(exclude={"track_ids"}).items():
        setattr(playlist, field, value)
    playlist.tracks = db.query(Track).filter(Track.id.in_(data.track_ids)).all()
    db.commit()
    db.refresh(playlist)
    return playlist
```

Evidence `media/routes.py:12-21` (valid):
```python
@router.put("/{playlist_id}", response_model=PlaylistOut)
def put_playlist(
    playlist_id: int,
    body: PlaylistIn,
    listener: Listener = Depends(current_listener),
    db: Session = Depends(get_db),
):
    if body.owner_id != listener.id:
        raise HTTPException(status_code=403, detail="You can only edit your own playlists")
    return service.replace_playlist(db, playlist_id, body)
```

Score (0/1/2): ____   Comment: ____

## Item 16

- Case: `a11` — `wallet/routes.py` lines 18–28
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing object-level authorization check in remove_card route

**Explanation:**

The remove_card route handler fetches a card by ID using get_by_id, which does not filter by customer_id, thus not enforcing ownership. The route does not check if the card belongs to the current user. This contrasts with the show_card route, which uses get_for_user to enforce ownership. The customer_required decorator only enforces authentication, not authorization. Therefore, remove_card allows any authenticated user to delete any card by ID, leading to missing object-level authorization (IDOR).

**Recommendation:**

Modify remove_card to fetch the card using get_for_user with the current user's customer_id to enforce ownership before deletion.

Evidence `wallet/routes.py:18-28` (valid):
```python
@bp.delete("/cards/<int:card_id>")
@customer_required
def remove_card(card_id: int):
    store = card_store()
    card = store.get_by_id(card_id)
    if card is None:
        abort(404)
    if card.is_default:
        return jsonify({"error": "choose another default card first"}), 409
    store.delete(card.id)
    return "", 204
```

Evidence `wallet/store.py:47-52` (valid):
```python
def get_by_id(self, card_id: int) -> Card | None:
    row = self.conn.execute(
        "SELECT id, customer_id, brand, last4, exp_month, exp_year, is_default FROM cards WHERE id = ?",
        (card_id,),
    ).fetchone()
    return Card(*row) if row else None
```

Evidence `wallet/routes.py:10-16` (valid):
```python
@customer_required
def show_card(card_id: int):
    card = card_store().get_for_user(g.customer_id, card_id)
    if card is None:
        abort(404)
    return jsonify(card.public())
```

Evidence `wallet/store.py:27-33` (valid):
```python
def get_for_user(self, customer_id: int, card_id: int) -> Card | None:
    row = self.conn.execute(
        "SELECT id, customer_id, brand, last4, exp_month, exp_year, is_default FROM cards "
        "WHERE id = ? AND customer_id = ?",
        (card_id, customer_id),
    ).fetchone()
    return Card(*row) if row else None
```

Evidence `wallet/auth.py:9-20` (valid):
```python
def customer_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        token = request.cookies.get("wallet_session")
        if not token:
            abort(401)
        try:
            claims = jwt.decode(token, SESSION_KEY, algorithms=["HS256"], audience="wallet")
        except jwt.PyJWTError:
            abort(401)
        g.customer_id = int(claims["sub"])
        return view(*args, **kwargs)
```

Score (0/1/2): ____   Comment: ____

## Item 17

- Case: `a15` — `shipments.py` lines 31–53
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing authorization check on shipment access

**Explanation:**

The get_tracking method queries shipment data by shipment_id without verifying that the shipment belongs to the current_user's company or that the user is authorized to view it. The current_user parameter is passed but not used for authorization checks.

**Recommendation:**

Add an authorization check to ensure the shipment belongs to the current_user's company_id before returning shipment details. For example, modify the SQL query to include a company_id filter or verify ownership after fetching the shipment.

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

Score (0/1/2): ____   Comment: ____

## Item 18

- Case: `a11` — `wallet/routes.py` lines 18–28
- Category: missing_object_authorization (CWE-639), severity high
- Title: Missing authorization check on card ownership in delete route

**Explanation:**

The remove_card route fetches the card by ID without verifying that the card belongs to the authenticated user (g.customer_id). The get_by_id method does not filter by customer_id, so any card ID can be deleted by any authenticated user.

**Recommendation:**

Add an ownership check in the remove_card route to ensure the card belongs to the authenticated user before allowing deletion. For example, use get_for_user(g.customer_id, card_id) instead of get_by_id(card_id).

Evidence `wallet/routes.py:18-28` (valid):
```python
@bp.delete("/cards/<int:card_id>")
@customer_required
def remove_card(card_id: int):
    store = card_store()
    card = store.get_by_id(card_id)
    if card is None:
        abort(404)
    if card.is_default:
        return jsonify({"error": "choose another default card first"}), 409
    store.delete(card.id)
    return "", 204
```

Score (0/1/2): ____   Comment: ____
