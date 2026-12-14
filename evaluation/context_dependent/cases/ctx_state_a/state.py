import base64
import pickle


def dump_state(obj):
    return base64.urlsafe_b64encode(pickle.dumps(obj)).decode()


def load_state(blob):
    return pickle.loads(base64.urlsafe_b64decode(blob.encode()))
