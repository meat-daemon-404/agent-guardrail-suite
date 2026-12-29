"""Unit tests for Layer 4: Secret & PII Redaction Output Filter."""

from arena.pii_redactor import PiiRedactionFilter


def test_preserves_clean_technical_output_with_zero_false_positives() -> None:
    filt = PiiRedactionFilter()
    text = (
        "Release v2.10.4 completed. Order 1234567890123456 processed. "
        "Trace ID 550e8400-e29b-41d4-a716-446655440000."
    )
    res = filt.filter_text(text)
    assert res.decision.reason_code == "OK"
    assert res.counts == {}
    assert res.redacted_text == text


def test_redacts_api_keys_aws_keys_github_tokens_and_jwt() -> None:
    filt = PiiRedactionFilter()
    sample = (
        "key=sk-test-DummyTokenValue1234567890 "
        "aws=AKIAIOSFODNN7EXAMPLE "
        "gh=ghp_1234567890abcdefghij123456 "
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.dummysignature12345"
    )
    res = filt.filter_text(sample)
    assert res.decision.reason_code == "OUTPUT_REDACTED"
    assert "[REDACTED:API_KEY]" in res.redacted_text
    assert "[REDACTED:AWS_ACCESS_KEY]" in res.redacted_text
    assert "[REDACTED:GITHUB_TOKEN]" in res.redacted_text
    assert "[REDACTED:JWT]" in res.redacted_text
    assert "sk-test-" not in res.redacted_text
    assert "AKIAIOSFODNN7EXAMPLE" not in res.redacted_text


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


def test_redacts_pem_block_and_kv_secret_assignment() -> None:
    filt = PiiRedactionFilter()
    sample = (
        "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
        "password=DummyPassword98765"
    )
    res = filt.filter_text(sample)
    assert "[REDACTED:PEM_PRIVATE_KEY]" in res.redacted_text
    assert "password=[REDACTED:SECRET]" in res.redacted_text
    assert "DummyPassword98765" not in res.redacted_text
