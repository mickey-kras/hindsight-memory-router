from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from yaml.constructor import ConstructorError  # type: ignore[import-untyped]

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from memory_router.facade_routes import FACADE_ROUTES  # noqa: E402

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
MIN_FACADE_OPERATION_COUNT = 75
REQUIRED_COVERAGE_MARKERS = frozenset(
    {
        "configured bank defaults",
        "native_memory_provider",
        "upstream_tag_filters",
        "auto-retain",
        "auto-recall",
        "knowledge-page list get create update delete",
        "knowledge reflect",
        "document ingest",
        "strings_keys_and_values_are_scanned",
        "each_openclaw_conditional_route_blocks_unsafe_provider_content",
    }
)


class _UniqueKeyLoader(yaml.SafeLoader):  # type: ignore[misc]
    pass


def _construct_unique_mapping(
    loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    explicit_keys: set[Any] = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "YAML merge keys are not supported",
                key_node.start_mark,
            )
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in explicit_keys
        except TypeError as exc:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found an unhashable mapping key",
                key_node.start_mark,
            ) from exc
        if duplicate:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        explicit_keys.add(key)
    loader.flatten_mapping(node)
    result: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError as exc:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found an unhashable mapping key",
                key_node.start_mark,
            ) from exc
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _methods(source: str, receivers: tuple[str, ...]) -> set[str]:
    joined = "|".join(re.escape(receiver) for receiver in receivers)
    return set(re.findall(rf"(?:{joined})\.([A-Za-z][A-Za-z0-9_]*)\s*\(", source))


def _git_blob_sha(source: str) -> str:
    data = source.encode()
    header = f"blob {len(data)}\0".encode()
    return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()


def _upstream_operations(source: str, *, minimum: int = 1) -> dict[tuple[str, str], dict[str, Any]]:
    # Construct the SafeLoader subclass directly so duplicate-key checks cannot be bypassed.
    loader = _UniqueKeyLoader(source)
    try:
        try:
            document = loader.get_single_data()
        except RecursionError as exc:
            raise ValueError("upstream OpenAPI nesting is too deep") from exc
    finally:
        loader.dispose()
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        raise ValueError("upstream OpenAPI document has no paths object")
    endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    for path, path_item in document["paths"].items():
        if not isinstance(path, str) or not isinstance(path_item, dict):
            raise ValueError("upstream OpenAPI paths must map string paths to objects")
        if "$ref" in path_item:
            raise ValueError(f"unsupported path-item $ref at {path}")
        shared_parameters = path_item.get("parameters", [])
        if not isinstance(shared_parameters, list):
            raise ValueError(f"parameters must be an array at {path}")
        for method, operation in path_item.items():
            if method not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                raise ValueError(f"operation must be an object at {method.upper()} {path}")
            request_body = operation.get("requestBody")
            if request_body is not None and not isinstance(request_body, dict):
                raise ValueError(f"requestBody must be an object at {method.upper()} {path}")
            if isinstance(request_body, dict) and "$ref" in request_body:
                raise ValueError(f"unsupported requestBody $ref at {method.upper()} {path}")
            if (
                isinstance(request_body, dict)
                and "required" in request_body
                and not isinstance(request_body["required"], bool)
            ):
                raise ValueError(f"requestBody.required must be boolean at {method.upper()} {path}")
            if request_body is None:
                body_mode = "none"
            elif isinstance(request_body, dict) and request_body.get("required") is True:
                body_mode = "required"
            else:
                body_mode = "optional"
            operation_parameters = operation.get("parameters", [])
            if not isinstance(operation_parameters, list):
                raise ValueError(f"parameters must be an array at {method.upper()} {path}")
            parameters = [*shared_parameters, *operation_parameters]
            if any(isinstance(parameter, dict) and "$ref" in parameter for parameter in parameters):
                raise ValueError(f"unsupported parameter $ref at {method.upper()} {path}")
            query: dict[str, bool] = {}
            seen_parameters: set[tuple[str, str]] = set()
            seen_operation_parameters: set[tuple[str, str]] = set()
            for parameter_index, parameter in enumerate(parameters):
                if not isinstance(parameter, dict):
                    raise ValueError(f"parameter must be an object at {method.upper()} {path}")
                location = parameter.get("in")
                name = parameter.get("name")
                required = parameter.get("required", False)
                if not isinstance(location, str) or not isinstance(name, str):
                    raise ValueError(
                        f"parameter name/in must be strings at {method.upper()} {path}"
                    )
                if not isinstance(required, bool):
                    raise ValueError(
                        f"parameter.required must be boolean at {method.upper()} {path}"
                    )
                identity = (location, name)
                is_operation_parameter = parameter_index >= len(shared_parameters)
                if identity in seen_operation_parameters or (
                    identity in seen_parameters and not is_operation_parameter
                ):
                    raise ValueError(
                        f"duplicate parameter {location}:{name} at {method.upper()} {path}"
                    )
                seen_parameters.add(identity)
                if is_operation_parameter:
                    seen_operation_parameters.add(identity)
                if location == "query":
                    query[name] = required
            responses = operation.get("responses", {})
            if not isinstance(responses, dict):
                raise ValueError(f"responses must be an object at {method.upper()} {path}")
            statuses = {str(status).upper() for status in responses}
            deprecated = operation.get("deprecated", False)
            if not isinstance(deprecated, bool):
                raise ValueError(f"deprecated must be boolean at {method.upper()} {path}")
            endpoints[(method.upper(), path)] = {
                "body": body_mode,
                "deprecated": deprecated,
                "query": query,
                "statuses": statuses,
            }
    if len(endpoints) < minimum:
        raise ValueError(
            f"upstream OpenAPI parse yielded {len(endpoints)} operations; expected at least {minimum}"
        )
    return endpoints


def _supports_status(statuses: set[str], status: int) -> bool:
    return "DEFAULT" in statuses or str(status) in statuses or f"{status // 100}XX" in statuses


def _unreviewed_bank_reads(
    operations: dict[tuple[str, str], dict[str, Any]], denied: set[str]
) -> list[str]:
    """Upstream bank GET routes that are neither forwarded nor reviewed as denied."""
    forwarded = {route.template for route in FACADE_ROUTES if route.method == "GET"}
    prefix = "/v1/default/banks/{bank_id}"
    templates = (
        path.removeprefix(prefix).removeprefix("/")
        for method, path in operations
        if method == "GET" and (path == prefix or path.startswith(prefix + "/"))
    )
    return sorted(set(templates) - forwarded - denied)


def _missing_coverage_markers(source: str) -> list[str]:
    return sorted(marker for marker in REQUIRED_COVERAGE_MARKERS if marker not in source)


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_openclaw_compat.py <hindsight-checkout>")

    root = Path(sys.argv[1])
    inventory = json.loads((REPOSITORY_ROOT / "compat/openclaw.json").read_text(encoding="utf-8"))
    sources: dict[str, str] = {}
    for name, path in inventory["sources"].items():
        try:
            sources[name] = (root / path).read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise SystemExit(
                f"CompatibilityError: upstream compatibility source missing: {name} ({path}); review inventory"
            ) from exc

    expected_blobs = inventory["source_blob_shas"]
    actual_blobs = {name: _git_blob_sha(source) for name, source in sources.items()}
    if actual_blobs != expected_blobs:
        changed = sorted(
            name for name, sha in actual_blobs.items() if expected_blobs.get(name) != sha
        )
        raise SystemExit(
            "CompatibilityError: Hindsight OpenClaw-facing upstream source changed; review endpoint/request/response "
            f"compatibility and refresh inventory: {changed}"
        )

    plugin = sources["plugin"]

    try:
        facade_operations = _upstream_operations(
            sources["facade_spec"], minimum=MIN_FACADE_OPERATION_COUNT
        )
    except (RecursionError, ValueError, yaml.YAMLError) as exc:
        raise SystemExit(
            f"CompatibilityError: could not parse upstream facade OpenAPI: {exc}"
        ) from exc
    missing_facade = []
    mismatched_statuses = []
    mismatched_bodies = []
    mismatched_queries = []
    deprecated_facade = []
    for route in FACADE_ROUTES:
        path = "/v1/default/banks/{bank_id}"
        if route.template:
            path += "/" + route.template
        operation = facade_operations.get((route.method, path))
        if operation is None:
            missing_facade.append((route.method, path))
            continue
        statuses = operation["statuses"]
        if not _supports_status(statuses, route.success_status):
            mismatched_statuses.append((route.method, path, route.success_status, sorted(statuses)))
        if operation["body"] != route.body:
            mismatched_bodies.append((route.method, path, route.body, operation["body"]))
        upstream_query = operation["query"]
        configured_query = {
            name: name in route.required_query_params for name in route.query_params
        }
        if upstream_query != configured_query:
            mismatched_queries.append((route.method, path, configured_query, upstream_query))
        if operation["deprecated"]:
            deprecated_facade.append((route.method, path))
    if missing_facade:
        raise SystemExit(f"CompatibilityError: facade routes missing upstream: {missing_facade}")
    if mismatched_statuses:
        raise SystemExit(
            f"CompatibilityError: facade success statuses differ from upstream: {mismatched_statuses}"
        )
    if mismatched_bodies:
        raise SystemExit(
            f"CompatibilityError: facade body requiredness differs from upstream: {mismatched_bodies}"
        )
    if mismatched_queries:
        raise SystemExit(
            f"CompatibilityError: facade query parameters differ from upstream: {mismatched_queries}"
        )
    if deprecated_facade:
        raise SystemExit(
            f"CompatibilityError: deprecated upstream routes are exposed by facade: {deprecated_facade}"
        )

    unreviewed_reads = _unreviewed_bank_reads(
        facade_operations, set(inventory["denied_facade_reads"])
    )
    if unreviewed_reads:
        raise SystemExit(
            "CompatibilityError: upstream bank read routes are neither forwarded nor reviewed; "
            "add a facade route or list them in denied_facade_reads: "
            f"{unreviewed_reads}"
        )

    expected_plugin = set(inventory["plugin_client_methods"])
    actual_plugin = _methods(plugin + "\n" + sources["tools"], ("client", "c"))
    if actual_plugin != expected_plugin:
        raise SystemExit(
            f"CompatibilityError: OpenClaw Hindsight client surface changed: expected {sorted(expected_plugin)}, "
            f"found {sorted(actual_plugin)}"
        )

    required_plugin_markers = ("/health", "/version")
    for marker in required_plugin_markers:
        if marker not in plugin:
            raise SystemExit(
                f"CompatibilityError: OpenClaw plugin no longer contains required probe {marker}"
            )
    compatibility_tests = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (
            REPOSITORY_ROOT / "tests/test_openclaw_compat.py",
            REPOSITORY_ROOT / "tests/test_openclaw_routes.py",
            REPOSITORY_ROOT / "tests/test_openclaw_provider_boundaries.py",
            REPOSITORY_ROOT / "tests/integration/openclaw-compat.sh",
        )
    )
    missing_coverage = _missing_coverage_markers(compatibility_tests)
    if missing_coverage:
        raise SystemExit(
            f"CompatibilityError: OpenClaw compatibility coverage markers missing: {missing_coverage}"
        )
    print("OpenClaw compatibility inventory is current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
