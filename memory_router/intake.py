"""Knowledge intake wiring: the source config, uploads (#1026), and pull sources (#1028)."""

from __future__ import annotations

from dataclasses import dataclass

from starlette.requests import Request
from starlette.responses import Response

from .admin import AdminActor
from .config import RouterSettings
from .db import Backend
from .hindsight import HindsightGateway
from .intake_admin import JsonBody, intake_admin_response
from .intake_config import IntakeConfig, PullSource, assert_read_only_banks, load_intake_config
from .intake_contributors import ContributorDirectory
from .intake_http import PREFIX, upload_response
from .intake_invites import ENROLMENTS_PATH, IntakeInvites, enrolment_response
from .intake_pipeline import IntakePipeline
from .intake_scheduler import PullScheduler
from .intake_shelf import configured_shelver
from .intake_translate import configured_translator
from .intake_uploads import IntakeUploads, configured_uploads, load_intake_key
from .limits import HindsightLimitConfig
from .models import WriterRegistry
from .principals import PrincipalRegistry


@dataclass(frozen=True, slots=True)
class Intake:
    config: IntakeConfig
    uploads: IntakeUploads | None
    pipeline: IntakePipeline | None = None
    scheduler: PullScheduler | None = None
    contributors: ContributorDirectory | None = None
    invites: IntakeInvites | None = None

    @property
    def banks(self) -> frozenset[str]:
        return self.config.banks

    def start(self) -> None:
        if self.pipeline is not None:
            self.pipeline.start()
        if self.scheduler is not None:
            self.scheduler.start()

    async def aclose(self) -> None:
        if self.scheduler is not None:
            await self.scheduler.aclose()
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
    key = load_intake_key(settings.memory_router_intake_key_file)
    db = backend.database
    contributors = ContributorDirectory(config, db, settings.memory_router_intake_key_days)
    uploads = configured_uploads(config, key, db, backend.create_limiter(), contributors)
    pipeline = IntakePipeline(
        config,
        db,
        key,
        hindsight,
        limits,
        contributors,
        retain_concurrency=settings.memory_router_intake_retain_concurrency,
        translator=configured_translator(
            settings.memory_router_intake_translate_url,
            settings.memory_router_intake_translate_model,
            settings.memory_router_intake_translate_key_file,
            settings.memory_router_intake_translate_language,
        ),
        shelver=configured_shelver(
            settings.memory_router_intake_shelf_url,
            settings.memory_router_intake_shelf_model,
            settings.memory_router_intake_shelf_key_file,
        ),
    )
    pulls = [source for source in config.sources if isinstance(source, PullSource)]
    scheduler = PullScheduler(pulls, db, key.public_key(), pipeline) if pulls else None
    invites = (
        IntakeInvites(
            contributors,
            key.public_key(),
            backend.create_limiter(),
            settings.memory_router_intake_url,
        )
        if uploads is not None
        else None
    )
    return Intake(config, uploads, pipeline, scheduler, contributors, invites)


async def intake_response(
    request: Request, pathname: str, intake: Intake | None
) -> Response | None:
    if not pathname.startswith(PREFIX) or intake is None or intake.uploads is None:
        return None
    if pathname == ENROLMENTS_PATH and intake.invites is not None:
        return await enrolment_response(request, intake.invites)
    response = await upload_response(request, pathname, intake.uploads)
    if intake.pipeline is not None and response.status_code < 300:
        intake.pipeline.wake()
    return response


async def intake_admin(
    request: Request,
    pathname: str,
    actor: AdminActor,
    intake: Intake | None,
    json_body: JsonBody,
) -> Response | None:
    pipeline = None if intake is None else intake.pipeline
    scheduler = None if intake is None else intake.scheduler
    invites = None if intake is None else intake.invites
    uploads = None if intake is None else intake.uploads
    return await intake_admin_response(
        request, pathname, actor, pipeline, scheduler, json_body, invites, uploads
    )
