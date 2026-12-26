import base64
import hashlib
import hmac
import io
import json

import pytest

from jwt_auditor.audit import audit
from jwt_auditor.cli import main
from jwt_auditor.token import TokenError, parse, verify_hmac

NOW = 1_800_000_000
STRONG = "k" * 20 + "9f2c71ab4e60d835"
GOOD = {"sub": "42", "iss": "https://id.test", "aud": "api", "iat": NOW, "exp": NOW + 900}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make(payload=GOOD, secret=STRONG, **header):
    header = {"alg": "HS256", "typ": "JWT", **header}
    body = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    return f"{body}.{b64(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())}"


def ids(raw, wordlist=()):
    return {f.rule_id for f in audit(parse(raw), wordlist, now=NOW)}


def test_rfc7515_example_verifies():
    """Appendix A.1 of RFC 7515."""
    token = parse(
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
    key = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
    assert verify_hmac(token, base64.urlsafe_b64decode(key + "=="))
    assert not verify_hmac(token, b"wrong")


def test_good_token_has_only_the_informational_note():
    assert ids(make()) == {"JWT-004"}


@pytest.mark.parametrize("alg", ["none", "None", "NONE", ""])
def test_unsigned(alg):
    assert "JWT-001" in ids(make(alg=alg))


def test_stripped_signature():
    assert "JWT-002" in ids(make().rsplit(".", 1)[0] + ".")


def test_builtin_and_wordlist_secrets():
    assert "JWT-003" in ids(make(secret="secret"))
    assert "JWT-003" not in ids(make(secret="tr0ub4dor"))
    assert "JWT-003" in ids(make(secret="tr0ub4dor"), wordlist=["a", "tr0ub4dor"])


def test_recovered_secret_is_masked():
    finding = next(f for f in audit(parse(make(secret="supersecret")), now=NOW) if f.rule_id == "JWT-003")
    assert "supersecret" not in finding.detail


@pytest.mark.parametrize("header, expected", [
    ({"jku": "https://evil.test/keys"}, "JWT-005"),
    ({"jwk": {"kty": "oct"}}, "JWT-006"),
    ({"kid": "../../dev/null"}, "JWT-007"),
])
def test_header_risks(header, expected):
    assert expected in ids(make(**header))


def test_normal_kid_is_fine():
    assert "JWT-007" not in ids(make(kid="2026-key-01"))


@pytest.mark.parametrize("change, expected", [
    ({"exp": None}, "JWT-008"),
    ({"exp": "tomorrow"}, "JWT-008"),
    ({"exp": NOW - 5}, "JWT-009"),
    ({"exp": NOW + 30 * 86400}, "JWT-010"),
    ({"user": {"password": "x"}}, "JWT-012"),
])
def test_claims(change, expected):
    assert expected in ids(make({**GOOD, **change}))


@pytest.mark.parametrize("raw", ["", "a.b", "a.b.c.d.e", "!!.??.--", "e30.W10.x", "e30.e30.a"])
def test_malformed_input(raw):
    with pytest.raises(TokenError):
        parse(raw)


def test_bearer_prefix():
    assert parse(f"Bearer {make()}\n").payload["sub"] == "42"


def test_cli(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(make(secret="secret")))
    assert main(["--json", "--fail-on", "high"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["severity"] == "high"
    monkeypatch.setattr("sys.stdin", io.StringIO("garbage"))
    assert main([]) == 2
