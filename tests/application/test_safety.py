import os

import pytest

from security_agent.safety import PathViolation, is_secret_file, redact, resolve_under


def test_resolve_under_accepts_inside(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "b.py").write_text("x")
    assert resolve_under(tmp_path, "a/b.py") == (tmp_path / "a" / "b.py").resolve()


@pytest.mark.parametrize("bad", ["../etc/passwd", "/etc/passwd", "a/../../x", "C:/windows", "", "a\x00b"])
def test_resolve_under_rejects(tmp_path, bad):
    with pytest.raises(PathViolation):
        resolve_under(tmp_path, bad)


def test_resolve_under_rejects_symlink_even_inside(tmp_path):
    (tmp_path / "real.py").write_text("x")
    os.symlink(tmp_path / "real.py", tmp_path / "link.py")
    with pytest.raises(PathViolation):
        resolve_under(tmp_path, "link.py")


def test_resolve_under_rejects_symlinked_dir(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "s.txt").write_text("secret")
    root = tmp_path / "root"
    root.mkdir()
    os.symlink(outside, root / "d")
    with pytest.raises(PathViolation):
        resolve_under(root, "d/s.txt")


def test_secret_files():
    assert is_secret_file(".env")
    assert is_secret_file("config/.env.production")
    assert is_secret_file("keys/server.pem")
    assert is_secret_file("home/id_rsa")
    assert not is_secret_file(".env.example")
    assert not is_secret_file("app/env.py")


def test_redact_common_tokens():
    text = 'API_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz123"\ntoken = "ghp_' + "a" * 36 + '"\nx = 1'
    out = redact(text)
    assert "abcdefghijklmnop" not in out and "ghp_aaaa" not in out
    assert out.count("\n") == text.count("\n")
