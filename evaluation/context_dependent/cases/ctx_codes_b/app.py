from flask import Flask, jsonify, request

from codes import expires_at, new_code
from store import QUESTIONS, save_round

app = Flask(__name__)


@app.post("/quiz/practice")
def start_practice():
    count = int((request.get_json(silent=True) or {}).get("count", 5))
    label = new_code()
    picked = pick_questions(count)
    save_round(label, [q["id"] for q in picked], expires_at())
    return jsonify({"round": label, "questions": [q["text"] for q in picked]})


@app.get("/quiz/practice/<label>")
def show_round(label):
    from store import load_round
    ids = load_round(label)
    if ids is None:
        return jsonify({"error": "round over"}), 404
    return jsonify({"round": label, "questions": [QUESTIONS[i]["text"] for i in ids]})


def pick_questions(count):
    import random
    return random.sample(list(QUESTIONS.values()), k=min(count, len(QUESTIONS)))
