![jwt-auditor, by Hosam Dyab](docs/banner.webp)

# jwt-auditor

[![CI](https://github.com/HosamDyab/jwt-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/jwt-auditor/actions/workflows/ci.yml)

Reviews a JSON Web Token for the mistakes that lead to authentication bypass: missing signatures, guessable HMAC keys, risky header fields, tokens that never expire and secrets stored in the payload. It works fully offline and has no dependencies.

![jwt-auditor running in a terminal](docs/screenshot.webp)

### [Try it in your browser](https://hosamdyab.github.io/lab/)

Paste your own text and see the result. Nothing is sent anywhere: the browser version gives the same answers as this Python version.

## Install and run

```bash
pip install git+https://github.com/HosamDyab/jwt-auditor
jwt-auditor token.txt
jwt-auditor < token.txt
```

The token comes from a file or stdin, not from an argument, so it stays out of the shell history and the process list.

```text
Header   {"alg": "HS256", "typ": "JWT", "kid": "../keys/dev"}
Claims   ["iat", "password", "role", "sub"]

HIGH   JWT-003  HMAC secret is guessable  (CWE-521)
       Signature verifies with: se*******
       fix: Rotate the key now and use at least 32 random bytes (RFC 7518, section 3.2).

HIGH   JWT-012  Sensitive data in the payload  (CWE-312)
       Claims: password
       fix: The payload is encoded, not encrypted. Keep an opaque ID and store the data server side.
```

## How it works

```mermaid
flowchart TD
    A[Raw token] --> P[Parse header, payload, signature]
    P --> S{Signed?}
    S -->|no| F1[JWT-001, JWT-002]
    S -->|HMAC| W[Test common secrets<br/>and optional wordlist]
    W --> F2[JWT-003, JWT-004]
    P --> H[Header: jku, x5u, jwk, kid] --> F3[JWT-005 to JWT-007]
    P --> L[Lifetime: exp, iat] --> F4[JWT-008 to JWT-010]
    P --> C[Claims: aud, iss, sensitive names] --> F5[JWT-011, JWT-012]
```

## Rules

| ID | Severity | Finding |
|---|---|---|
| JWT-001 | High | `alg` is `none` or empty |
| JWT-002 | High | Signature is empty |
| JWT-003 | High | HMAC secret found in the built-in list or a wordlist |
| JWT-004 | Info | Symmetric key: every verifier can also issue tokens |
| JWT-005 | Medium | `jku` or `x5u` points to a remote key |
| JWT-006 | Medium | `jwk` embeds the verification key |
| JWT-007 | Medium | `kid` looks like a path or a query |
| JWT-008 | Medium | No usable `exp` |
| JWT-009 | Info | Token has expired |
| JWT-010 | Low | Lifetime is longer than 24 hours |
| JWT-011 | Low | `aud` or `iss` is missing |
| JWT-012 | High | Payload contains passwords, keys or similar data |

Options: `--wordlist FILE` tests more secrets, `--json` prints machine-readable output, `--fail-on LEVEL` sets the exit code for CI.

## Limits

A token shows how it was issued, not how the server verifies it. Whether a server accepts `none` or an expired token has to be tested on the application itself, with permission. RSA, ECDSA and EdDSA signatures are not verified, and encrypted tokens (JWE) are not supported.

## Tests

![Test run of jwt-auditor, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

The HMAC code is tested against the example in RFC 7515, appendix A.1. MIT, see [LICENSE](LICENSE).
