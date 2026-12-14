"""Small team notes service: users keep private notes and can search their own notes."""
import sqlite3

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)
DB_PATH = "notes.db"

USERS = {"tok-alice": "alice", "tok-bob": "bob"}


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


def init_db(conn):
    conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)")
    conn.commit()


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    user = USERS.get(token)
    if user is None:
        abort(401)
    return user


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.post("/notes")
def create_note():
    user = current_user()
    data = request.get_json(force=True)
    db = get_db()
    cur = db.execute("INSERT INTO notes (owner, title, body) VALUES (?, ?, ?)",
                     (user, data.get("title", ""), data.get("body", "")))
    db.commit()
    return jsonify({"id": cur.lastrowid}), 201


@app.get("/notes/<int:note_id>")
def get_note(note_id):
    current_user()
    row = get_db().execute("SELECT id, owner, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.get("/notes/search")
def search_notes():
    user = current_user()
    term = request.args.get("q", "")
    query = f"SELECT id, title FROM notes WHERE owner = '{user}' AND title LIKE '%{term}%'"
    rows = get_db().execute(query).fetchall()
    return jsonify([dict(r) for r in rows])


@app.delete("/notes/<int:note_id>")
def delete_note(note_id):
    user = current_user()
    db = get_db()
    row = db.execute("SELECT owner FROM notes WHERE id = ?", (note_id,)).fetchone()
    if row is None:
        abort(404)
    if row["owner"] != user:
        abort(403)
    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    return "", 204


if __name__ == "__main__":
    with sqlite3.connect(DB_PATH) as conn:
        init_db(conn)
    app.run(host="0.0.0.0", port=5000, debug=True)
