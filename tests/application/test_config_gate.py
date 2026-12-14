from security_agent.config import Settings


def s(**env):
    return Settings.from_env(env={k: str(v) for k, v in env.items()})


def test_mock_is_default_and_allowed():
    st = s()
    assert st.provider == "mock"
    assert st.model_gate()[0] is True


def test_openai_endpoint_blocked_without_paid_permission():
    ok, reason = s(LLM_PROVIDER="openai_compatible", MODEL_NAME="some-model", OPENAI_API_KEY="k").model_gate()
    assert not ok and "ALLOW_PAID_API" in reason


def test_model_must_be_explicit():
    ok, reason = s(LLM_PROVIDER="openai_compatible", OPENAI_BASE_URL="http://localhost:11434/v1").model_gate()
    assert not ok and "MODEL_NAME" in reason


def test_local_endpoint_allowed_without_key():
    ok, _ = s(LLM_PROVIDER="openai_compatible", OPENAI_BASE_URL="http://localhost:11434/v1",
              MODEL_NAME="qwen2.5-coder:7b").model_gate()
    assert ok


def test_plain_http_remote_refused_even_if_paid_allowed():
    ok, _ = s(LLM_PROVIDER="openai_compatible", OPENAI_BASE_URL="http://example.com/v1", MODEL_NAME="m",
              OPENAI_API_KEY="k", ALLOW_PAID_API="true").model_gate()
    assert not ok


def test_remote_allowed_only_with_flag_and_key():
    base = dict(LLM_PROVIDER="openai_compatible", MODEL_NAME="m", ALLOW_PAID_API="true")
    assert not s(**base).model_gate()[0]
    assert s(**base, OPENAI_API_KEY="k").model_gate()[0]


def test_public_dict_has_no_secret():
    st = s(LLM_PROVIDER="openai_compatible", OPENAI_API_KEY="sk-secret-value-123456789012345", MODEL_NAME="m")
    assert "sk-secret" not in str(st.public_dict())
    assert "sk-secret" not in repr(st)
