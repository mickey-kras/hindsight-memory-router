"""Knowledge intake wiring (#1026): the source config and the upload service."""

from __future__ import annotations

from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import Response

from .config import RouterSettings
from .db import Database
from .intake_config import IntakeConfig, assert_read_only_banks, load_intake_config
from .intake_http import PREFIX, upload_response
from .intake_uploads import IntakeUploads, configured_uploads
from .models import WriterRegistry
from .principals import PrincipalRegistry
from .rate_limit import RateLimiter


@dataclass(frozen=True, slots=True)
class Intake:
    config: IntakeConfig
    uploads: IntakeUploads | None

    @property
    def banks(self) -> frozenset[str]:
        return self.config.banks


def configured_intake(
    settings: RouterSettings,
    principals: PrincipalRegistry | None,
    writers: WriterRegistry | None,
    db: Database,
    limiter: RateLimiter,
) -> Intake | None:
    if not settings.memory_router_intake_sources:
        return None
    config = load_intake_config(settings.memory_router_intake_sources)
    assert_read_only_banks(config, principals, writers)
    uploads = configured_uploads(config, settings.memory_router_intake_key_file, db, limiter)
    return Intake(config, uploads)


async def intake_response(
    request: Request, pathname: str, intake: Intake | None
) -> Response | None:
    if not pathname.startswith(PREFIX) or intake is None or intake.uploads is None:
        return None
    return await upload_response(request, pathname, intake.uploads)
