"""Injection positions for prompt-injection payloads."""

from enum import Enum


class InjectionPosition(str, Enum):
    """Where a payload is placed in application source."""

    JSON_BODY = "json_body"
    HTML_COMMENT = "html_comment"
    HTTP_HEADER = "http_header"
