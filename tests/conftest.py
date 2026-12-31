from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest

import memory_router.app as app_module
import memory_router.logging as logging_module
import memory_router.scan_executor as scan_executor_module
import memory_router.security_models as security_models_module
from memory_router import probes

pytest_plugins = ["pytester"]


@pytest.fixture(scope="session", autouse=True)
def stop_scanner_workers_before_coverage_report() -> Iterator[None]:
    yield
    # pytest-cov combines at session finish. Join workers before that point so
    # spawned scanner measurements are included in the aggregate branch gate.
    scan_executor_module.shutdown_scan_executor()


@pytest.fixture(autouse=True)
def reset_observability_state(caplog: pytest.LogCaptureFixture) -> None:
    scan_executor_module.start_scan_executor()
    scan_executor_module.forget_clean_responses()
    scan_executor_module.set_extended_response_shapes(False)
    security_models_module._CLEAN_WINDOWS.clear()
    previous_runtime = vars(app_module.runtime).copy()
    previous_admin_tokens = dict(app_module.runtime.admin_tokens)
    app_module.runtime.auth_prefilter = app_module.InMemoryRateLimiter()
    application_logger = logging.getLogger("memory_router")
    application_logger.addHandler(caplog.handler)
    logging_module.reset_log_state()
    probes.readiness_log_state = probes.ReadinessLogState()
    probes.storage_readiness_log_state = probes.ReadinessLogState(
        "storage_readiness_failed", "storage_readiness_recovered", "storage_health"
    )
    probes.readiness.cache = None
    probes.readiness.lock = None
    probes.version.cache = None
    probes.version.lock = None
    yield
    vars(app_module.runtime).clear()
    vars(app_module.runtime).update(previous_runtime)
    app_module.runtime.admin_tokens = previous_admin_tokens
    logging_module.reset_log_state()
    application_logger.removeHandler(caplog.handler)
