def build_digest_pdf(user_id: int) -> bytes:
    lines = [f"Weekly digest for user {user_id}"]
    body = "\n".join(lines).encode("latin-1")
    return b"%PDF-1.4\n" + body + b"\n%%EOF\n"
