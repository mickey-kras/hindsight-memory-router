"""Knowledge intake wiring (#1026): the source config and the upload service."""

from __future__ import annotations

from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import Response

from .admin import AdminActor
from .config import RouterSettings
from .db import Backend
from .hindsight import HindsightGateway
from .intake_admin import JsonBody, intake_admin_response
from .intake_config import IntakeConfig, assert_read_only_banks, load_intake_config
from .intake_http import PREFIX, upload_response
from .intake_pipeline import IntakePipeline
from .intake_uploads import IntakeUploads, configured_uploads
from .limits import HindsightLimitConfig
from .models import WriterRegistry
from .principals import PrincipalRegistry


@dataclass(frozen=True, slots=True)
class Intake:
    config: IntakeConfig
    uploads: IntakeUploads | None
    pipeline: IntakePipeline | None = None

    @property
    def banks(self) -> frozenset[str]:
        return self.config.banks

    def start(self) -> None:
        if self.pipeline is not None:
            self.pipeline.start()

    async def aclose(self) -> None:
        if self.pipeline is not None:
            await self.pipeline.aclose()


def configured_intake(
    settings: RouterSettings,
    principals: PrincipalRegistry | None,
    writers: WriterRegistry | None,
    backend: Backend,
    hindsight: HindsightGateway,
    limits: HindsightLimitConfig,
) -> Intake | None:
    if not settings.memory_router_intake_sources:
        return None
    config = load_intake_config(settings.memory_router_intake_sources)
    assert_read_only_banks(config, principals, writers)
    uploads = configured_uploads(
        config, settings.memory_router_intake_key_file, backend.database, backend.create_limiter()
    )
    pipeline = (
        None
        if uploads is None
        else IntakePipeline(config, backend.database, uploads.private_key, hindsight, limits)
    )
    return Intake(config, uploads, pipeline)


async def intake_response(
    request: Request, pathname: str, intake: Intake | None
) -> Response | None:
    if not pathname.startswith(PREFIX) or intake is None or intake.uploads is None:
        return None
    response = await upload_response(request, pathname, intake.uploads)
    if intake.pipeline is not None and response.status_code < 300:
        intake.pipeline.wake()
    return response


async def intake_admin(
    request: Request,
    pathname: str,
    method: str,
    actor: AdminActor,
    intake: Intake | None,
    json_body: JsonBody,
) -> Response | None:
    pipeline = None if intake is None else intake.pipeline
    return await intake_admin_response(request, pathname, method, actor, pipeline, json_body)
