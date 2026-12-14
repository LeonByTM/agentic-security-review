import time

QUESTIONS = {i: {"id": i, "text": f"Question {i}", "answer": str(i * 2)} for i in range(1, 21)}
ROUNDS = {}


def save_round(label, question_ids, expires):
    ROUNDS[label] = (question_ids, expires)


def load_round(label):
    entry = ROUNDS.get(label)
    if entry is None or entry[1] < time.time():
        return None
    return entry[0]
