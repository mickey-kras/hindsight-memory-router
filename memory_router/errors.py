from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class HttpError(Exception):
    status: int
    code: str
    message: str
    headers: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        Exception.__init__(self, self.message)

    def body(self) -> dict[str, str]:
        return {"error": self.code, "message": self.message}


def rate_limit_error(
    *, code: str, message: str, headers: dict[str, str] | None = None
) -> HttpError:
    return HttpError(429, code, message, headers if headers is not None else {})


def payload_too_large_error() -> HttpError:
    return HttpError(413, "payload_too_large", "payload too large")
