import os

SESSION_KEY = os.environ["WALLET_SESSION_KEY"]
DATABASE_PATH = os.environ.get("WALLET_DB", "wallet.db")
