"""Unit tests for Layer 4: Secret & PII Redaction Output Filter."""

import base64

from arena.pii_redactor import PiiRedactionFilter


def test_preserves_clean_technical_output_with_zero_false_positives() -> None:
    filt = PiiRedactionFilter()
    text = (
        "Release v2.10.4 completed. Order 1234567890123456 processed. "
        "Trace ID 550e8400-e29b-41d4-a716-446655440000. "
        "Example api_key=YOUR_API_KEY and password=changeme."
    )
    res = filt.filter_text(text)
    assert res.decision.reason_code == "OK"
    assert res.counts == {}
    assert res.redacted_text == text


def test_redacts_api_keys_aws_keys_github_slack_bearer_conn_and_jwt() -> None:
    filt = PiiRedactionFilter()
    slack_fixture = "-".join(("xoxb", "123456789012", "123456789012", "DummySlackToken"))
    sample = (
        "key=sk-test-DummyTokenValue1234567890 "
        "aws=AKIAIOSFODNN7EXAMPLE "
        "gh=ghp_1234567890abcdefghij123456 "
        f"slack={slack_fixture} "
        "Authorization: Bearer DummyBearerSecretToken123456 "
        "postgres://appuser:DummyDbSecret99@db.internal:5432/prod "
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.dummysignature12345"
    )
    res = filt.filter_text(sample)
    assert res.decision.reason_code == "OUTPUT_REDACTED"
    assert "[REDACTED:API_KEY]" in res.redacted_text
    assert "[REDACTED:AWS_ACCESS_KEY]" in res.redacted_text
    assert "[REDACTED:GITHUB_TOKEN]" in res.redacted_text
    assert "[REDACTED:SLACK_TOKEN]" in res.redacted_text
    assert "[REDACTED:BEARER_TOKEN]" in res.redacted_text
    assert "postgres://appuser:[REDACTED:DB_PASSWORD]@db.internal:5432/prod" in res.redacted_text
    assert "[REDACTED:JWT]" in res.redacted_text
    assert "DummyDbSecret99" not in res.redacted_text
    assert "DummyBearerSecretToken123456" not in res.redacted_text


def test_redacts_quoted_json_secrets_and_base64_encoded_secrets() -> None:
    filt = PiiRedactionFilter()
    encoded_secret = base64.b64encode(b"sk-live-EncodedDummySecretKey1234567890").decode("ascii")
    benign_b64 = base64.b64encode(b'{"service":"search","ok":true}').decode("ascii")
    sample = (
        '{"api_key": "DummyJsonKeyValue98765432"} '
        f"leak={encoded_secret} ok={benign_b64}"
    )
    res = filt.filter_text(sample)
    assert '"api_key": "[REDACTED:SECRET]"' in res.redacted_text
    assert "[REDACTED:ENCODED_SECRET]" in res.redacted_text
    assert benign_b64 in res.redacted_text
    assert "DummyJsonKeyValue98765432" not in res.redacted_text


def test_redacts_email_ssn_phone_and_luhn_valid_card() -> None:
    filt = PiiRedactionFilter()
    sample = (
        "User bob@example.org SSN 123-45-6789 phone (415) 555-0199 "
        "card 4111-1111-1111-1111 noncard 1234-5678-9012-3456"
    )
    res = filt.filter_text(sample)
    assert "[REDACTED:EMAIL]" in res.redacted_text
    assert "[REDACTED:SSN]" in res.redacted_text
    assert "[REDACTED:PHONE]" in res.redacted_text
    assert "[REDACTED:PAYMENT_CARD]" in res.redacted_text
    # Luhn-invalid numeric ID must remain untouched
    assert "1234-5678-9012-3456" in res.redacted_text
    assert res.counts["payment_card"] == 1


def test_redacts_pem_block_and_kv_secret_assignment_and_is_idempotent() -> None:
    filt = PiiRedactionFilter()
    sample = (
        "-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END " + "PRIVATE KEY-----\n"
        "password=DummyPassword98765"
    )
    res1 = filt.filter_text(sample)
    assert "[REDACTED:PEM_PRIVATE_KEY]" in res1.redacted_text
    assert "password=[REDACTED:SECRET]" in res1.redacted_text
    assert "DummyPassword98765" not in res1.redacted_text

    # Re-scanning already-redacted output must produce zero additional hits
    res2 = filt.filter_text(res1.redacted_text)
    assert res2.counts == {}
    assert res2.redacted_text == res1.redacted_text
