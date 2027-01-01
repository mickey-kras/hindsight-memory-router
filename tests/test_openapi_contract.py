from __future__ import annotations

import json
import pathlib

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
EXPECTED_ROUTES = {
    "/v1/owner": {"get"},
    "/v1/owner/agents": {"get", "post"},
    "/v1/owner/banks": {"post"},
    "/v1/owner/agents/{name}/grants": {"put"},
    **{
        f"/v1/owner/agents/{{name}}/{action}": {"post"}
        for action in ("code", "suspend", "resume", "revoke")
    },
    "/v1/owner/quarantine/queue": {"get"},
    "/v1/owner/quarantine/stats": {"get"},
    "/v1/owner/quarantine/items/{quarantine_id}": {"get"},
    **{
        f"/v1/owner/quarantine/items/{{quarantine_id}}/{action}": {"post"}
        for action in ("approve", "reject", "postpone")
    },
    "/auth/human/start": {"post"},
    "/auth/human/exchange": {"post"},
    "/auth/human/refresh": {"post"},
    "/auth/human/sign-out": {"post"},
    "/auth/human/mode": {"get"},
    "/auth/console/mode": {"get"},
    "/auth/console/login/options": {"post"},
    "/auth/console/login": {"post"},
    "/auth/console/logout": {"post"},
    "/auth/console/session": {"get"},
    "/auth/console/step-up/options": {"post"},
    "/auth/console/credentials": {"get", "post"},
    "/auth/console/credentials/options": {"post"},
    "/auth/console/credentials/{credential}/remove": {"post"},
    "/auth/console/decrypt-keys": {"get", "post"},
    "/auth/console/exceptions": {"get", "post"},
    "/auth/console/exceptions/{exception_id}/revoke": {"post"},
    "/health": {"get"},
    "/health/live": {"get"},
    "/health/ready": {"get"},
    "/ready": {"get"},
    "/version": {"get"},
    "/metrics": {"get"},
    "/v1/default/banks": {"get"},
    "/v1/default/banks/{writer_id}/memories": {"post"},
    "/v1/default/banks/{writer_id}/memories/recall": {"post"},
    "/admin/quarantine/queue": {"get"},
    "/admin/quarantine/stats": {"get"},
    "/admin/quarantine/cleanup": {"post"},
    "/admin/quarantine/bulk/approve": {"post"},
    "/admin/quarantine/bulk/reject": {"post"},
    "/admin/quarantine/bulk/postpone": {"post"},
    "/admin/quarantine/items/{quarantine_id}": {"get"},
    "/admin/quarantine/items/{quarantine_id}/revoke": {"post"},
    "/admin/quarantine/items/{quarantine_id}/approve": {"post"},
    "/admin/quarantine/items/{quarantine_id}/reject": {"post"},
    "/admin/quarantine/items/{quarantine_id}/postpone": {"post"},
    "/admin/quarantine/items/{quarantine_id}/reconcile": {"post"},
    "/admin/quarantine/items/{quarantine_id}/reevaluate": {"post"},
    "/admin/quarantine/items/{quarantine_id}/mask_preview": {"post"},
    "/admin/quarantine/items/{quarantine_id}/approve_masked": {"post"},
    "/v1/intake/sources/{source_id}/uploads": {"post"},
    "/admin/intake/documents": {"get"},
    "/admin/intake/documents/{document_id}": {"get"},
    "/admin/intake/documents/{document_id}/approve": {"post"},
    "/admin/intake/documents/{document_id}/reject": {"post"},
    "/admin/intake/documents/{document_id}/remove": {"post"},
    "/admin/intake/documents/{document_id}/edit": {"post"},
    "/admin/intake/documents/{document_id}/pages/{page}": {"get"},
    "/admin/intake/bulk/approve": {"post"},
    "/admin/intake/bulk/remove": {"post"},
    "/admin/intake/sources": {"get"},
    "/admin/intake/sources/{source_id}/sync": {"post"},
    "/admin/intake/sources/{source_id}/uploads": {"post"},
    "/admin/intake/contributors": {"get", "post"},
    "/admin/intake/contributors/{key_id}/renew": {"post"},
    "/admin/intake/contributors/{key_id}/revoke": {"post"},
    "/admin/intake/invites": {"post"},
    "/v1/intake/enrolments": {"post"},
    "/admin/connectors": {"get"},
    "/admin/connectors/families/{family_id}/revoke": {"post"},
    "/admin/connectors/revoke-all": {"post"},
    "/admin/principals": {"get", "post"},
    "/admin/principals/{principal_id}/code": {"post"},
    "/admin/principals/{principal_id}/suspend": {"post"},
    "/admin/principals/{principal_id}/resume": {"post"},
    "/admin/principals/{principal_id}/revoke": {"post"},
    "/auth/enrol": {"post"},
}


def _facade_routes() -> dict[str, set[str]]:
    from memory_router.facade_routes import FACADE_ROUTES

    routes: dict[str, set[str]] = {}
    for route in FACADE_ROUTES:
        path = "/v1/default/banks/{bank_id}"
        if route.template:
            path += "/" + route.template
        routes.setdefault(path, set()).add(route.method.lower())
    return routes


OPENCLAW_ROUTES = _facade_routes()


def _spec() -> dict[str, object]:
    return json.loads(pathlib.Path("openapi/openapi.json").read_text())


def _openclaw_spec() -> dict[str, object]:
    return json.loads(pathlib.Path("openapi/openclaw.json").read_text())


def _methods(spec: dict[str, object]) -> dict[str, set[str]]:
    paths = spec["paths"]
    assert isinstance(paths, dict)
    return {
        path: set(value) & HTTP_METHODS for path, value in paths.items() if isinstance(value, dict)
    }


def test_openapi_paths_and_methods_match_composed_router_surface() -> None:
    assert _methods(_spec()) == EXPECTED_ROUTES
    assert _methods(_openclaw_spec()) == OPENCLAW_ROUTES


def test_human_security_schemes_match_eligible_operations() -> None:
    from memory_router.facade_routes import FACADE_ROUTES
    from memory_router.principals import facade_scope

    core = _spec()
    facade = _openclaw_spec()
    assert isinstance(core["components"], dict)
    assert isinstance(facade["components"], dict)
    assert (
        core["components"]["securitySchemes"]["HumanToken"]
        == facade["components"]["securitySchemes"]["HumanToken"]
    )
    human = {"HumanToken": []}
    readiness = {"/health", "/health/ready", "/ready"}
    eligible = (
        readiness
        | {
            "/version",
            "/v1/default/banks",
            "/v1/default/banks/{writer_id}/memories",
            "/v1/default/banks/{writer_id}/memories/recall",
            "/auth/human/sign-out",
        }
        | {path for path in EXPECTED_ROUTES if path.startswith("/v1/owner")}
    )
    paths = core["paths"]
    assert isinstance(paths, dict)
    for path, operations in paths.items():
        for method in EXPECTED_ROUTES[path]:
            security = operations[method]["security"]
            assert (human in security) == (path in eligible), (path, method)
            if path in readiness:
                assert {} in security

    safe_scopes = {
        "bank.list",
        "bank.config.read",
        "memory.recall",
        "memory.retain",
        "memory.reflect",
    }
    paths = facade["paths"]
    assert isinstance(paths, dict)
    for route in FACADE_ROUTES:
        path = "/v1/default/banks/{bank_id}" + ("/" + route.template if route.template else "")
        security = paths[path][route.method.lower()]["security"]
        assert (human in security) == (facade_scope(route) in safe_scopes), (path, route.method)


def test_openapi_surface_is_backed_by_dispatch_handlers() -> None:
    source = "\n".join(
        pathlib.Path(path).read_text()
        for path in (
            "memory_router/app.py",
            "memory_router/item_actions_http.py",
            "memory_router/request_dispatch.py",
            "memory_router/metrics_http.py",
            "memory_router/human_auth.py",
            "memory_router/owner_http.py",
            "memory_router/owner_review.py",
            "memory_router/hardware_key_http.py",
            "memory_router/intake_http.py",
            "memory_router/intake_admin.py",
            "memory_router/intake_contributors.py",
            "memory_router/intake_invites.py",
            "memory_router/intake.py",
            "memory_router/connectors_admin.py",
            "memory_router/enrolled_admin.py",
        )
    )
    markers = {
        "/auth/human/start": 'operation == "start"',
        "/auth/human/exchange": "self.exchange(ExchangeLogin.model_validate(value))",
        "/auth/human/refresh": "self.refresh(RefreshSession.model_validate(value))",
        "/auth/human/sign-out": 'operation == "sign-out"',
        "/auth/human/mode": 'request.method == "GET" and operation == "mode"',
        "/auth/console/mode": 'method == "GET" and operation == "mode"',
        "/auth/console/login/options": 'if operation == "login/options":',
        "/auth/console/login": 'if operation == "login":',
        "/auth/console/logout": 'if operation == "logout":',
        "/auth/console/session": 'method == "GET" and operation == "session"',
        "/auth/console/step-up/options": '"step-up/options"',
        "/auth/console/credentials": 'operation == "credentials" and method in {"GET", "POST"}',
        "/auth/console/credentials/options": 'operation == "credentials/options"',
        "/auth/console/credentials/{credential}/remove": 'r"credentials/([0-9a-f]{64})/remove"',
        "/auth/console/decrypt-keys": 'operation == "decrypt-keys" and method in {"GET", "POST"}',
        "/auth/console/exceptions": 'operation == "exceptions" and method in {"GET", "POST"}',
        "/auth/console/exceptions/{exception_id}/revoke": 'r"exceptions/([0-9a-f-]{36})/revoke"',
        "/health": '@app.get("/health")',
        "/health/live": '@app.get("/health/live")',
        "/health/ready": '@app.get("/health/ready")',
        "/ready": '@app.get("/ready")',
        "/version": 'pathname == "/version"',
        "/metrics": 'pathname == "/metrics" and method == "GET" and enabled',
        "/v1/default/banks": 'pathname == "/v1/default/banks"',
        "/v1/default/banks/{writer_id}/memories": r"/v1/default/banks/([^/]+)/memories(?:/(recall))?",
        "/v1/default/banks/{writer_id}/memories/recall": 'action == "recall"',
        "/admin/quarantine/queue": 'pathname == "/admin/quarantine/queue"',
        "/admin/quarantine/stats": 'pathname == "/admin/quarantine/stats"',
        "/admin/quarantine/cleanup": 'pathname == "/admin/quarantine/cleanup"',
        "/admin/quarantine/bulk/approve": '"/admin/quarantine/bulk/approve",',
        "/admin/quarantine/bulk/reject": '"/admin/quarantine/bulk/reject",',
        "/admin/quarantine/bulk/postpone": '"/admin/quarantine/bulk/postpone",',
        "/admin/quarantine/items/{quarantine_id}": r"/admin/quarantine/items/([^/]+)(?:/(approve|approve_masked|mask_preview|reject|postpone|reconcile|revoke|reevaluate))?",
        "/admin/quarantine/items/{quarantine_id}/revoke": '"revoke": _revoke_item_response',
        "/admin/quarantine/items/{quarantine_id}/approve": '"approve": _approve_item_response',
        "/admin/quarantine/items/{quarantine_id}/reject": '"reject": _reject_item_response',
        "/admin/quarantine/items/{quarantine_id}/postpone": '"postpone": _postpone_item_response',
        "/admin/quarantine/items/{quarantine_id}/reconcile": '"reconcile": _reconcile_item_response',
        "/admin/quarantine/items/{quarantine_id}/reevaluate": '"reevaluate": _reevaluate_item_response',
        "/admin/quarantine/items/{quarantine_id}/mask_preview": '"mask_preview": _mask_preview_response',
        "/admin/quarantine/items/{quarantine_id}/approve_masked": '"approve_masked": _approve_masked_response',
        "/v1/intake/sources/{source_id}/uploads": r"/v1/intake/sources/([a-z0-9][a-z0-9-]{0,63})/uploads",
        "/admin/intake/documents": 'pathname == "/admin/intake/documents"',
        "/admin/intake/documents/{document_id}": "_DOCUMENT_PATH.fullmatch(pathname)",
        "/admin/intake/documents/{document_id}/approve": '"approve": "approved"',
        "/admin/intake/documents/{document_id}/reject": '"reject": "rejected"',
        "/admin/intake/documents/{document_id}/remove": 'return "removing"',
        "/admin/intake/documents/{document_id}/edit": "_EDIT_PATH.fullmatch(pathname)",
        "/admin/intake/documents/{document_id}/pages/{page}": "_PAGE_PATH.fullmatch(pathname)",
        "/admin/intake/bulk/approve": "INTAKE_BULK_PATH.fullmatch(pathname)",
        "/admin/intake/bulk/remove": "INTAKE_BULK_PATH.fullmatch(pathname)",
        "/admin/intake/sources": 'pathname == "/admin/intake/sources"',
        "/admin/intake/sources/{source_id}/sync": "_SYNC_PATH.fullmatch(pathname)",
        "/admin/intake/sources/{source_id}/uploads": "OPERATOR_UPLOAD_PATH.fullmatch(pathname)",
        "/admin/intake/contributors": 'pathname == CONTRIBUTORS_PATH and method == "POST"',
        "/admin/intake/contributors/{key_id}/renew": 'match.group(2) == "renew"',
        "/admin/intake/contributors/{key_id}/revoke": "else directory.revoke",
        "/admin/intake/invites": 'pathname == INVITES_PATH and method == "POST"',
        "/v1/intake/enrolments": "pathname == ENROLMENTS_PATH",
        "/admin/connectors": 'method == "GET" and pathname == PREFIX',
        "/admin/connectors/families/{family_id}/revoke": "REVOKE_PATH.fullmatch(pathname)",
        "/admin/connectors/revoke-all": "pathname == REVOKE_ALL_PATH",
        "/admin/principals": "principals.create(principal_id, role, actor.label)",
        "/admin/principals/{principal_id}/code": "principals.new_code(principal_id, actor.label)",
        **{
            f"/admin/principals/{{principal_id}}/{action}": "/(code|suspend|resume|revoke)"
            for action in ("suspend", "resume", "revoke")
        },
        "/auth/enrol": "pathname == enrolled_admin.ENROL_PATH",
        "/v1/owner": "pathname == PREFIX",
        "/v1/owner/agents": "pathname == AGENTS_PATH",
        "/v1/owner/banks": "pathname == BANKS_PATH",
        "/v1/owner/agents/{name}/grants": "GRANTS_PATH.fullmatch(pathname)",
        **{
            f"/v1/owner/agents/{{name}}/{action}": "AGENT_ACTION_PATH.fullmatch(pathname)"
            for action in ("code", "suspend", "resume", "revoke")
        },
        "/v1/owner/quarantine/queue": "pathname == QUEUE_PATH",
        "/v1/owner/quarantine/stats": "pathname == STATS_PATH",
        "/v1/owner/quarantine/items/{quarantine_id}": "ITEM_PATH.fullmatch(pathname)",
        **{
            f"/v1/owner/quarantine/items/{{quarantine_id}}/{action}": "(approve|reject|postpone)"
            for action in ("approve", "reject", "postpone")
        },
    }
    assert set(markers) == set(EXPECTED_ROUTES)
    for path, marker in markers.items():
        assert marker in source, f"OpenAPI path has no dispatcher marker: {path}"

    assert "match_facade_route(method, pathname)" in source


def test_console_mode_openapi_exposes_only_recipient_key_id_and_attested() -> None:
    from dataclasses import fields

    from memory_router.envelope import MAX_QUARANTINE_RECIPIENTS, RECIPIENT_KEY_ID_RE
    from memory_router.hardware_key_settings import RecipientAttestation

    spec = _spec()
    assert spec["paths"]["/auth/console/mode"]["get"]["security"] == []
    schemas = spec["components"]["schemas"]
    mode = schemas["ConsoleMode"]
    assert mode["additionalProperties"] is False
    assert mode["required"] == ["hardware_key_mode", "postpone_step_up", "recipients", "pq_wrap"]
    assert mode["properties"]["pq_wrap"]["enum"] == ["off", "hybrid", "pq-only"]
    assert mode["properties"]["recipients"]["maxItems"] == MAX_QUARANTINE_RECIPIENTS
    assert mode["properties"]["recipients"]["items"] == {
        "$ref": "#/components/schemas/ConsoleRecipient"
    }
    recipient = schemas["ConsoleRecipient"]
    assert recipient["additionalProperties"] is False
    names = [field.name for field in fields(RecipientAttestation)]
    assert recipient["required"] == names == list(recipient["properties"])
    assert recipient["properties"]["key_id"]["pattern"] == f"^{RECIPIENT_KEY_ID_RE.pattern}$"
    assert recipient["properties"]["attested"]["type"] == "boolean"


def test_metrics_openapi_describes_authenticated_prometheus_text() -> None:
    from memory_router.metrics import CONTENT_TYPE

    paths = _spec()["paths"]
    assert isinstance(paths, dict)
    operation = paths["/metrics"]["get"]

    assert operation["security"] == [{"AdminToken": []}, {"PrincipalToken": []}]
    assert operation["responses"]["200"]["content"] == {
        CONTENT_TYPE: {"schema": {"type": "string"}}
    }
    assert {"401", "403", "404", "429", "503"} <= operation["responses"].keys()


def test_version_and_recall_openapi_match_hindsight_facade() -> None:
    spec = _spec()
    paths = spec["paths"]
    assert isinstance(paths, dict)
    version = paths["/version"]["get"]
    assert "503" in version["responses"]
    assert version["security"] == [{"RouterToken": []}, {"PrincipalToken": []}, {"HumanToken": []}]
    assert version["responses"]["401"] == {"$ref": "#/components/responses/Unauthorized"}
    assert {"200", "401", "4XX", "502", "503", "504"} <= set(version["responses"])

    schemas = spec["components"]["schemas"]
    version_schema = schemas["VersionResponse"]
    assert version_schema["required"] == ["api_version", "features"]
    assert set(version_schema["properties"]) == {"api_version", "features"}

    recall_schema = schemas["RecallResponse"]
    assert set(recall_schema["properties"]) == {
        "results",
        "chunks",
        "entities",
        "source_facts",
        "trace",
        "partial",
        "failed_banks",
        "blocked",
    }


def test_principal_endpoints_document_shared_limit_failures() -> None:
    spec = _spec()
    paths = spec["paths"]
    principal_operations = (
        paths["/v1/default/banks"]["get"],
        paths["/v1/default/banks/{writer_id}/memories"]["post"],
        paths["/v1/default/banks/{writer_id}/memories/recall"]["post"],
    )
    expected = {"$ref": "#/components/responses/PrincipalLimitUnavailable"}
    assert principal_operations[0]["responses"]["503"] == expected
    for operation in principal_operations[1:]:
        assert operation["responses"]["503"] == {"$ref": "#/components/responses/MemoryUnavailable"}

    unavailable = spec["components"]["responses"]["PrincipalLimitUnavailable"]
    assert "Retry-After" in unavailable["headers"]


def test_openclaw_openapi_success_statuses_match_dispatch() -> None:
    from memory_router.facade_routes import FACADE_ROUTES

    paths = _openclaw_spec()["paths"]
    assert isinstance(paths, dict)
    for route in FACADE_ROUTES:
        path = "/v1/default/banks/{bank_id}"
        if route.template:
            path += "/" + route.template
        responses = paths[path][route.method.lower()]["responses"]
        assert str(route.success_status) in responses


def test_openclaw_openapi_documents_auth_blocking_and_upstream_statuses() -> None:
    spec = _openclaw_spec()
    paths = spec["paths"]
    assert isinstance(paths, dict)
    for path_item in paths.values():
        assert isinstance(path_item, dict)
        for method, operation in path_item.items():
            if method not in HTTP_METHODS:
                continue
            assert operation["security"][:2] == [{"RouterToken": []}, {"PrincipalToken": []}]
            responses = operation["responses"]
            assert {"400", "401", "403", "404", "422", "429", "4XX", "502", "503", "504"} <= set(
                responses
            )
            assert ("413" in responses) is ("requestBody" in operation)


def test_openclaw_openapi_documents_route_metadata_and_response_schemas() -> None:
    from memory_router.facade_routes import FACADE_ROUTES

    paths = _openclaw_spec()["paths"]
    assert isinstance(paths, dict)
    for route in FACADE_ROUTES:
        path = "/v1/default/banks/{bank_id}"
        if route.template:
            path += "/" + route.template
        operation = paths[path][route.method.lower()]
        query = {
            parameter["name"]: parameter.get("required") is True
            for parameter in operation.get("parameters", [])
            if parameter.get("in") == "query"
        }
        assert query == {name: name in route.required_query_params for name in route.query_params}
        request_body = operation.get("requestBody")
        if route.body == "none":
            assert request_body is None
        else:
            assert request_body["required"] is (route.body == "required")
        success = operation["responses"][str(route.success_status)]
        assert "schema" in success["content"]["application/json"]

    assert paths["/v1/default/banks/{bank_id}/audit-logs/stats"]["get"]["operationId"] == (
        "hindsightGetAuditLogsStats"
    )
    rate_limited = _openclaw_spec()["components"]["responses"]["RateLimited"]
    assert "Retry-After" in rate_limited["headers"]
    scan_unavailable = _openclaw_spec()["components"]["responses"]["ScanUnavailable"]
    assert "Retry-After" in scan_unavailable["headers"]


def test_openclaw_strict_contracts_have_exact_openapi_schemas() -> None:
    spec = _openclaw_spec()
    paths = spec["paths"]
    expected = {
        ("/v1/default/banks/{bank_id}", "put"): "BankProfileResponse",
        ("/v1/default/banks/{bank_id}/config", "patch"): "BankConfigResponse",
        ("/v1/default/banks/{bank_id}/mental-models", "get"): "MentalModelListResponse",
        ("/v1/default/banks/{bank_id}/mental-models", "post"): "CreateMentalModelResponse",
        (
            "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}",
            "get",
        ): "MentalModelResponse",
        (
            "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}",
            "patch",
        ): "MentalModelResponse",
        ("/v1/default/banks/{bank_id}/reflect", "post"): "ReflectResponse",
    }
    for (path, method), schema_name in expected.items():
        schema = paths[path][method]["responses"]["200"]["content"]["application/json"]["schema"]
        assert schema == {"$ref": f"#/components/schemas/{schema_name}"}

    schemas = spec["components"]["schemas"]
    assert schemas["BankProfileResponse"]["required"] == [
        "bank_id",
        "name",
        "disposition",
        "mission",
    ]
    assert schemas["BankConfigResponse"]["required"] == ["bank_id", "config", "overrides"]
    assert schemas["MentalModelResponse"]["required"] == ["id", "bank_id", "name"]
    assert schemas["MentalModelListResponse"]["required"] == ["items"]
    assert schemas["CreateMentalModelResponse"]["required"] == ["operation_id"]
    assert schemas["ReflectResponse"]["required"] == ["text"]

    reflect = paths["/v1/default/banks/{bank_id}/reflect"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]
    assert reflect["properties"]["query"] == {
        "type": "string",
        "minLength": 1,
        "pattern": r"\S",
    }
    assert set(reflect["properties"]) == {
        "query",
        "max_tokens",
        "budget",
        "types",
        "tags",
        "tags_match",
        "trace",
    }


def test_retain_success_accepts_quarantine_objects_also_matching_upstream() -> None:
    media = _spec()["paths"]["/v1/default/banks/{writer_id}/memories"]["post"]["responses"]["200"][
        "content"
    ]["application/json"]
    assert media["schema"] == {
        "anyOf": [
            {"$ref": "#/components/schemas/QuarantinedResponse"},
            {"$ref": "#/components/schemas/UpstreamResponse"},
        ]
    }
    assert media["examples"]["quarantined"]["value"]["queued"] is True
