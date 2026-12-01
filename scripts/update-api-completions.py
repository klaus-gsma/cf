#!/usr/bin/env python3

"""Build the compact offline API-completion catalog from Cloudflare OpenAPI."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Iterable


HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
MAX_PARAMETER_VALUES = 12
MAX_PARAMETER_VALUE_BYTES = 256
MAX_BODY_BYTES = 1024
MAX_BODY_DEPTH = 5
MAX_OBJECT_PROPERTIES = 12
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
SHELL_SAFE_SCALAR = re.compile(r"^[A-Za-z0-9_./,:+@%=-]+$")
AUTHORIZATION_VALUE = re.compile(r"^\s*(?:bearer|basic)\s+\S+\s*$", re.IGNORECASE)
SENSITIVE_TERMS = {
    "apikey",
    "apitoken",
    "accesskey",
    "accesskeyid",
    "authtoken",
    "bearertoken",
    "clientsecret",
    "credential",
    "credentials",
    "password",
    "passphrase",
    "privatekey",
    "psk",
    "ikepsk",
    "ipsecpsk",
    "presharedkey",
    "secret",
    "secretaccesskey",
    "secretkey",
    "secretvalue",
    "sessiontoken",
    "tunnelsecret",
}
SENSITIVE_FRAGMENTS = {
    "accesskey",
    "accesstoken",
    "apikey",
    "apitoken",
    "authtoken",
    "bearertoken",
    "clientsecret",
    "passphrase",
    "password",
    "privatekey",
    "presharedkey",
    "refreshtoken",
    "secretaccesskey",
    "secretkey",
    "sessiontoken",
    "tunnelsecret",
}


class CatalogError(ValueError):
    """An invalid or unusable OpenAPI document."""


def local_reference(document: dict[str, Any], reference: str) -> Any | None:
    if not reference.startswith("#/"):
        return None
    value: Any = document
    try:
        for token in reference[2:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            value = value[token] if isinstance(value, dict) else value[int(token)]
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    return value


def dereference(document: dict[str, Any], value: Any) -> Any:
    """Resolve a local reference shallowly while retaining meaningful siblings."""
    if not isinstance(value, dict):
        return value
    reference = value.get("$ref")
    if not isinstance(reference, str):
        return value
    target = local_reference(document, reference)
    if not isinstance(target, dict):
        return value
    result = dict(target)
    result.update({key: item for key, item in value.items() if key != "$ref"})
    return result


def clean_summary(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.replace("\t", " ").split())


def normalize_path(value: str) -> str:
    replacements = {
        "{account_identifier}": "{account_id}",
        "{accountId}": "{account_id}",
        "{zone_identifier}": "{zone_id}",
        "{zoneId}": "{zone_id}",
    }
    for original, normalized in replacements.items():
        value = value.replace(original, normalized)
    return value


def operation_parameters(
    document: dict[str, Any], path_item: dict[str, Any], operation: dict[str, Any]
) -> list[dict[str, Any]]:
    # OpenAPI says an operation-level parameter replaces a path-level parameter
    # with the same name and location. Preserve that behavior in the catalog.
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in list(path_item.get("parameters") or []) + list(
        operation.get("parameters") or []
    ):
        parameter = dereference(document, raw)
        if not isinstance(parameter, dict):
            continue
        name = parameter.get("name")
        location = parameter.get("in")
        if isinstance(name, str) and name and isinstance(location, str):
            merged[(location, name)] = parameter
    return list(merged.values())


def scalar_text(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        if not value or CONTROL_CHARACTERS.search(value):
            return None
        if len(value.encode("utf-8")) > MAX_PARAMETER_VALUE_BYTES:
            return None
        if not SHELL_SAFE_SCALAR.fullmatch(value):
            return None
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and math.isfinite(value):
        return json.dumps(value, allow_nan=False, separators=(",", ":"))
    return None


def sensitive_name(value: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "", value.lower())
    return (
        any(fragment in normalized for fragment in SENSITIVE_FRAGMENTS)
        or normalized in SENSITIVE_TERMS
        or normalized in {"accesstoken", "refreshtoken", "token"}
    )


def nested_body_schema(
    schema: Any,
    document: dict[str, Any],
    *,
    property_name: str | None = None,
    references: frozenset[str] = frozenset(),
) -> Any | None:
    if not isinstance(schema, dict):
        return None
    reference = schema.get("$ref")
    if isinstance(reference, str) and reference not in references:
        target = local_reference(document, reference)
        if isinstance(target, dict):
            merged = dict(target)
            merged.update({key: value for key, value in schema.items() if key != "$ref"})
            return nested_body_schema(
                merged,
                document,
                property_name=property_name,
                references=references | {reference},
            )
    if property_name is None:
        items = schema.get("items")
        if isinstance(items, dict):
            return items
    else:
        properties = schema.get("properties")
        if isinstance(properties, dict) and isinstance(properties.get(property_name), dict):
            return properties[property_name]
    for composition in ("allOf", "oneOf", "anyOf"):
        branches = schema.get(composition)
        if not isinstance(branches, list):
            continue
        for branch in branches:
            nested = nested_body_schema(
                branch,
                document,
                property_name=property_name,
                references=references,
            )
            if nested is not None:
                return nested
    return None


def redacted_body_placeholder(
    value: Any, schema: Any, document: dict[str, Any] | None
) -> Any:
    if document is not None and schema_expected_types(schema, document):
        return sensitive_schema_placeholder(schema, document)
    if isinstance(value, dict):
        return {}
    if isinstance(value, list):
        return []
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return 0
    if value is None:
        return None
    return ""


def sanitize_body_example(
    value: Any,
    schema: Any = None,
    document: dict[str, Any] | None = None,
    field_name: str = "",
) -> Any:
    if field_name and sensitive_name(field_name):
        return redacted_body_placeholder(value, schema, document)
    if isinstance(value, dict):
        return {
            key: sanitize_body_example(
                item,
                nested_body_schema(schema, document, property_name=key)
                if document is not None
                else None,
                document,
                key,
            )
            for key, item in value.items()
            if isinstance(key, str)
        }
    if isinstance(value, list):
        item_schema = (
            nested_body_schema(schema, document) if document is not None else None
        )
        return [sanitize_body_example(item, item_schema, document) for item in value]
    if isinstance(value, str) and (
        "PRIVATE KEY" in value
        or re.search(r"(?:password|secret|api[-_ ]?token)", value, re.IGNORECASE)
        or AUTHORIZATION_VALUE.fullmatch(value)
    ):
        return redacted_body_placeholder(value, schema, document)
    return value


def iter_example_values(value: Any, document: dict[str, Any]) -> Iterable[Any]:
    if not isinstance(value, dict):
        return
    for name in sorted(value):
        example = dereference(document, value[name])
        if isinstance(example, dict) and "value" in example:
            yield example["value"]


def iter_schema_values(
    schema: Any, document: dict[str, Any], references: frozenset[str] = frozenset()
) -> Iterable[Any]:
    if not isinstance(schema, dict):
        return
    reference = schema.get("$ref")
    if isinstance(reference, str):
        if reference in references:
            return
        target = local_reference(document, reference)
        if isinstance(target, dict):
            merged = dict(target)
            merged.update({key: value for key, value in schema.items() if key != "$ref"})
            yield from iter_schema_values(merged, document, references | {reference})
        return

    for key in ("default", "example", "const"):
        if key in schema:
            yield schema[key]
    enum = schema.get("enum")
    if isinstance(enum, list):
        yield from enum
    for composition in ("oneOf", "anyOf", "allOf"):
        branches = schema.get(composition)
        if isinstance(branches, list):
            for branch in branches:
                yield from iter_schema_values(branch, document, references)
    schema_type = schema.get("type")
    if schema_type == "boolean" or (
        isinstance(schema_type, list) and "boolean" in schema_type
    ):
        yield False
        yield True


def parameter_values(parameter: dict[str, Any], document: dict[str, Any]) -> list[str]:
    raw_values: list[Any] = []
    if "example" in parameter:
        raw_values.append(parameter["example"])
    raw_values.extend(iter_example_values(parameter.get("examples"), document))
    raw_values.extend(iter_schema_values(parameter.get("schema"), document))

    result: list[str] = []
    seen: set[str] = set()
    for raw in raw_values:
        value = scalar_text(raw)
        if value is None or value in seen:
            continue
        seen.add(value)
        result.append(value)
        if len(result) >= MAX_PARAMETER_VALUES:
            break
    return result


def json_size(value: Any) -> int | None:
    try:
        rendered = json.dumps(
            value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True
        )
    except (TypeError, ValueError):
        return None
    return len(rendered.encode("utf-8"))


def bounded_example(value: Any) -> Any | None:
    size = json_size(value)
    if size is None or size > MAX_BODY_BYTES:
        return None
    return value


def schema_type(schema: dict[str, Any]) -> str:
    value = schema.get("type")
    if isinstance(value, list):
        value = next((item for item in value if item != "null"), "")
    if isinstance(value, str):
        return value
    if isinstance(schema.get("properties"), dict):
        return "object"
    if "items" in schema:
        return "array"
    return ""


def schema_expected_types(
    schema: Any,
    document: dict[str, Any],
    references: frozenset[str] = frozenset(),
) -> set[str]:
    if not isinstance(schema, dict):
        return set()
    reference = schema.get("$ref")
    if isinstance(reference, str):
        if reference in references:
            return set()
        target = local_reference(document, reference)
        if isinstance(target, dict):
            merged = dict(target)
            merged.update({key: value for key, value in schema.items() if key != "$ref"})
            return schema_expected_types(merged, document, references | {reference})

    expected: set[str] = set()
    raw_type = schema.get("type")
    if isinstance(raw_type, str):
        expected.add(raw_type)
    elif isinstance(raw_type, list):
        expected.update(value for value in raw_type if isinstance(value, str))
    if not expected:
        inferred = schema_type(schema)
        if inferred:
            expected.add(inferred)
    for composition in ("oneOf", "anyOf", "allOf"):
        branches = schema.get(composition)
        if isinstance(branches, list):
            for branch in branches:
                expected.update(schema_expected_types(branch, document, references))
    if schema.get("nullable") is True:
        expected.add("null")
    return expected


def value_json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float) and math.isfinite(value):
        return "number"
    return ""


def normalize_body_example(
    value: Any, schema: Any, document: dict[str, Any]
) -> Any | None:
    expected = schema_expected_types(schema, document)
    container_types = expected.difference({"null"})
    if isinstance(value, str) and container_types in ({"object"}, {"array"}):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return None

    actual = value_json_type(value)
    if not actual:
        return None
    if expected:
        accepted = set(expected)
        if "number" in accepted:
            accepted.add("integer")
        if actual not in accepted:
            return None
    return bounded_example(sanitize_body_example(value, schema, document))


def sensitive_schema_placeholder(schema: Any, document: dict[str, Any]) -> Any:
    expected = schema_expected_types(schema, document)
    if "object" in expected:
        return {}
    if "array" in expected:
        return []
    if "boolean" in expected:
        return False
    if "integer" in expected or "number" in expected:
        return 0
    if expected == {"null"}:
        return None
    return ""


def schema_template(
    schema: Any,
    document: dict[str, Any],
    *,
    depth: int = 0,
    references: frozenset[str] = frozenset(),
) -> Any | None:
    if not isinstance(schema, dict):
        return None
    if depth >= MAX_BODY_DEPTH:
        kind = schema_type(schema)
        return {} if kind == "object" else [] if kind == "array" else None

    reference = schema.get("$ref")
    if isinstance(reference, str):
        if reference in references:
            target = local_reference(document, reference)
            return {} if isinstance(target, dict) and schema_type(target) == "object" else None
        target = local_reference(document, reference)
        if isinstance(target, dict):
            merged = dict(target)
            merged.update({key: value for key, value in schema.items() if key != "$ref"})
            return schema_template(
                merged,
                document,
                depth=depth,
                references=references | {reference},
            )

    for key in ("example", "default", "const"):
        if key in schema:
            example = normalize_body_example(schema[key], schema, document)
            if example is not None:
                return example
    enum = schema.get("enum")
    if isinstance(enum, list):
        for value in enum:
            example = normalize_body_example(value, schema, document)
            if example is not None:
                return example

    all_of = schema.get("allOf")
    if isinstance(all_of, list) and all_of:
        combined: dict[str, Any] = {}
        fallback: Any | None = None
        for branch in all_of:
            value = schema_template(
                branch, document, depth=depth + 1, references=references
            )
            if isinstance(value, dict):
                combined.update(value)
            elif fallback is None and value is not None:
                fallback = value
        direct = {key: value for key, value in schema.items() if key != "allOf"}
        if direct:
            value = schema_template(
                direct, document, depth=depth + 1, references=references
            )
            if isinstance(value, dict):
                combined.update(value)
            elif fallback is None and value is not None:
                fallback = value
        if combined:
            return combined
        if fallback is not None:
            return fallback

    for composition in ("oneOf", "anyOf"):
        branches = schema.get(composition)
        if isinstance(branches, list):
            for branch in branches:
                value = schema_template(
                    branch, document, depth=depth + 1, references=references
                )
                if value is not None:
                    return value

    kind = schema_type(schema)
    if kind == "object":
        properties = schema.get("properties")
        if not isinstance(properties, dict):
            return {}
        required = {
            item for item in schema.get("required", []) if isinstance(item, str)
        }
        writable = [
            name
            for name in sorted(properties)
            if not (
                isinstance(properties[name], dict)
                and properties[name].get("readOnly") is True
            )
        ]
        selected = [name for name in writable if name in required]
        if not selected:
            selected = writable
        selected = selected[:MAX_OBJECT_PROPERTIES]
        result: dict[str, Any] = {}
        for name in selected:
            if sensitive_name(name):
                value = sensitive_schema_placeholder(properties[name], document)
            else:
                value = schema_template(
                    properties[name],
                    document,
                    depth=depth + 1,
                    references=references,
                )
            result[name] = value
        return result
    if kind == "array":
        item = schema_template(
            schema.get("items"), document, depth=depth + 1, references=references
        )
        return [] if item is None else [item]
    if kind == "boolean":
        return False
    if kind == "integer":
        minimum = schema.get("minimum")
        return minimum if isinstance(minimum, int) else 0
    if kind == "number":
        minimum = schema.get("minimum")
        return minimum if isinstance(minimum, (int, float)) else 0
    if kind == "string":
        return "value" if (schema.get("minLength") or 0) > 0 else ""
    return None


def media_example(
    media: dict[str, Any], schema: Any, document: dict[str, Any]
) -> Any | None:
    if "example" in media:
        value = normalize_body_example(media["example"], schema, document)
        if value is not None:
            return value
    for value in iter_example_values(media.get("examples"), document):
        example = normalize_body_example(value, schema, document)
        if example is not None:
            return example
    return None


def request_body_template(operation: dict[str, Any], document: dict[str, Any]) -> str:
    request_body = dereference(document, operation.get("requestBody"))
    if not isinstance(request_body, dict):
        return ""
    content = request_body.get("content")
    if not isinstance(content, dict):
        return ""
    media: Any = content.get("application/json")
    if not isinstance(media, dict):
        json_types = sorted(
            key
            for key in content
            if key.lower().split(";", 1)[0].endswith("+json")
        )
        if json_types:
            media = content[json_types[0]]
    if not isinstance(media, dict):
        return ""
    schema = media.get("schema")
    value = media_example(media, schema, document)
    if value is None:
        value = schema_template(schema, document)
    if value is None:
        return ""
    try:
        rendered = json.dumps(
            value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True
        )
    except (TypeError, ValueError):
        return ""
    if len(rendered.encode("utf-8")) > MAX_BODY_BYTES:
        return ""
    return rendered


def hint_field(
    parameters: list[dict[str, Any]], location: str, document: dict[str, Any]
) -> str:
    hints: dict[str, list[str]] = {}
    for parameter in parameters:
        if parameter.get("in") != location:
            continue
        name = parameter.get("name")
        if not isinstance(name, str) or not name:
            continue
        if sensitive_name(name):
            continue
        values = parameter_values(parameter, document)
        if values:
            hints[name] = values
    if not hints:
        return ""
    return json.dumps(hints, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def catalog_rows(document: dict[str, Any]) -> list[str]:
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise CatalogError("OpenAPI document has no paths object.")
    rows: set[str] = set()
    for path, raw_path_item in paths.items():
        if not isinstance(path, str):
            continue
        path_item = dereference(document, raw_path_item)
        if not isinstance(path_item, dict):
            continue
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            parameters = operation_parameters(document, path_item, operation)
            queries = sorted(
                {
                    parameter["name"]
                    for parameter in parameters
                    if parameter.get("in") == "query"
                    and isinstance(parameter.get("name"), str)
                    and parameter["name"]
                }
            )
            headers = sorted(
                {
                    parameter["name"]
                    for parameter in parameters
                    if parameter.get("in") == "header"
                    and isinstance(parameter.get("name"), str)
                    and parameter["name"]
                }
            )
            summary = clean_summary(operation.get("summary")) or clean_summary(
                operation.get("operationId")
            )
            fields = [
                method.upper(),
                normalize_path(path),
                ",".join(queries),
                ",".join(headers),
                summary,
                hint_field(parameters, "query", document),
                hint_field(parameters, "header", document),
                request_body_template(operation, document),
            ]
            if any("\t" in field or "\n" in field or "\r" in field for field in fields):
                raise CatalogError(f"operation produced an invalid TSV field: {method} {path}")
            rows.add("\t".join(fields))
    return sorted(rows)


def load_document(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise CatalogError(f"Input is not an OpenAPI JSON document: {error}") from error
    if not isinstance(document, dict) or not isinstance(document.get("openapi"), str):
        raise CatalogError("Input is not an OpenAPI JSON document.")
    return document


def write_catalog(output: Path, source: str, sha256: str, rows: list[str]) -> None:
    if not rows:
        raise CatalogError("OpenAPI schema produced no operations.")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise CatalogError("OpenAPI schema SHA-256 is invalid.")
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", dir=output.parent, text=True
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("# Generated from Cloudflare API OpenAPI; do not edit manually.\n")
            handle.write(f"# Source: {source}\n")
            handle.write(f"# SHA-256: {sha256}\n")
            handle.write(
                "# Columns: METHOD, PATH, QUERY_PARAMETERS, HEADER_PARAMETERS, "
                "SUMMARY, QUERY_VALUE_HINTS, HEADER_VALUE_HINTS, JSON_BODY_TEMPLATE\n"
            )
            handle.write("\n".join(rows))
            handle.write("\n")
        os.chmod(temporary_name, 0o644)
        os.replace(temporary_name, output)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(
            "Usage: update-api-completions.py <schema> <output> <source-label> <sha256>",
            file=sys.stderr,
        )
        return 2
    schema_path, output_path, source, sha256 = (
        Path(argv[1]),
        Path(argv[2]),
        argv[3],
        argv[4],
    )
    try:
        rows = catalog_rows(load_document(schema_path))
        write_catalog(output_path, source, sha256, rows)
    except CatalogError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"Updated {output_path} with {len(rows)} API operations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
