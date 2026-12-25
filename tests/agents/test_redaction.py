import logging

from apps.api.redaction import RedactingFilter


def test_secrets_are_removed_from_log_records():
    record = logging.LogRecord(
        "x",
        logging.ERROR,
        "",
        0,
        "key %s header %s",
        ("sk-ant-api03-abcDEF_123", "Bearer abc.def-ghi"),
        None,
    )
    RedactingFilter().filter(record)
    message = record.getMessage()
    assert "abcDEF" not in message and "abc.def" not in message
    assert message.count("[redacted]") == 2
