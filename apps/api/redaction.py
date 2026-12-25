"""Log filter that keeps credentials out of the logs."""

import logging

from intelligence.redact import redact


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        record.__dict__.pop("color_message", None)  # uvicorn's unredacted copy
        if record.exc_info:
            record.exc_text = redact(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        return True


def install_redaction() -> None:
    handler = logging.StreamHandler()
    handler.addFilter(RedactingFilter())
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    # uvicorn has its own handlers. Its access log is left alone: that formatter needs the args.
    for existing in logging.getLogger("uvicorn").handlers:
        existing.addFilter(RedactingFilter())
