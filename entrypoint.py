#!/usr/bin/env python3
"""Standalone GitHub Action entrypoint for OpenAPI Breaking-Diff Gate.

Zero external dependencies (Python 3.11+ stdlib only).
Mirrors the deterministic OpenAPI 3.x diff & security rules from pricegate.apigate.
"""

from __future__ import annotations

import json
import os
import re
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

HTTP_METHODS: tuple[str, ...] = ("get", "post", "put", "patch", "delete")
MUTATION_METHODS: tuple[str, ...] = ("post", "put", "patch", "delete")
SUCCESS_STATUSES: tuple[str, ...] = ("200", "201")
LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass
class APIChange:
    rule_id: str
    severity: str
    path: str
    method: str | None
    message: str


@dataclass
class OpenAPIDiffReport:
    breaking_changes_count: int
    security_warnings_count: int
    recommended_bump: str
    gate_status: str
    changes: list[APIChange]


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if idx == 0 or line[idx - 1] != "\\":
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if val[0] == '"':
            try:
                return json.loads(val)
            except json.JSONDecodeError:
                return val[1:-1]
        return val[1:-1].replace("''", "'")
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if (val.startswith("{") and val.endswith("}")) or (val.startswith("[") and val.endswith("]")):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            inner = val[1:-1].strip()
            if val.startswith("["):
                return [_parse_yaml_scalar(item) for item in inner.split(",") if item.strip()]
            mapping: dict[str, Any] = {}
            for pair in inner.split(","):
                if ":" in pair:
                    k, v = pair.split(":", 1)
                    mapping[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v)
            return mapping
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _split_yaml_kv(text: str) -> tuple[str, str | None] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if idx == 0 or text[idx - 1] != "\\":
                in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = str(_parse_yaml_scalar(text[:idx]))
                rest = text[idx + 1 :].strip()
                return key, (rest if rest != "" else None)
    return None


def _parse_basic_yaml(text: str) -> Any:
    raw_lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip() or cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.strip()))

    if not raw_lines:
        return {}

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        indent, content = raw_lines[index]
        if content.startswith("- ") or content == "-":
            items: list[Any] = []
            while index < len(raw_lines):
                cur_indent, cur = raw_lines[index]
                if cur_indent < min_indent or (cur_indent == min_indent and not (cur.startswith("- ") or cur == "-")):
                    break
                if cur_indent != indent:
                    break
                after_dash = cur[1:].strip()
                index += 1
                if not after_dash:
                    if index < len(raw_lines) and raw_lines[index][0] > cur_indent:
                        val, index = parse_block(index, raw_lines[index][0])
                        items.append(val)
                    else:
                        items.append(None)
                else:
                    kv = _split_yaml_kv(after_dash)
                    if kv is not None:
                        k, v_str = kv
                        item_map: dict[str, Any] = {}
                        if v_str is not None:
                            item_map[k] = _parse_yaml_scalar(v_str)
                        elif index < len(raw_lines) and raw_lines[index][0] > cur_indent + 1:
                            val, index = parse_block(index, raw_lines[index][0])
                            item_map[k] = val
                        else:
                            item_map[k] = None
                        if index < len(raw_lines) and raw_lines[index][0] > cur_indent:
                            extra, index = parse_block(index, raw_lines[index][0])
                            if isinstance(extra, dict):
                                item_map.update(extra)
                        items.append(item_map)
                    else:
                        items.append(_parse_yaml_scalar(after_dash))
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(raw_lines):
            cur_indent, cur = raw_lines[index]
            if cur_indent < min_indent or cur_indent != indent:
                break
            kv = _split_yaml_kv(cur)
            if kv is None:
                index += 1
                continue
            k, v_str = kv
            index += 1
            if v_str is not None:
                mapping[k] = _parse_yaml_scalar(v_str)
            elif index < len(raw_lines) and raw_lines[index][0] > cur_indent:
                val, index = parse_block(index, raw_lines[index][0])
                mapping[k] = val
            else:
                mapping[k] = None
        return mapping, index

    result, _ = parse_block(0, raw_lines[0][0])
    return result


def load_spec(path_str: str) -> tuple[dict[str, Any] | None, str | None]:
    path = Path(path_str)
    if not path.is_file():
        return None, f"Spec file not found: {path_str}"
    raw = path.read_text(encoding="utf-8", errors="replace")
    if not raw.strip():
        return None, f"Spec file is empty: {path_str}"

    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed, None
        return None, f"Spec file '{path_str}' must contain a top-level object."
    except json.JSONDecodeError:
        pass

    try:
        import yaml  # type: ignore[import-not-found]

        parsed = yaml.safe_load(raw)
        if isinstance(parsed, dict):
            return parsed, None
        return None, f"Spec file '{path_str}' must contain a top-level mapping."
    except Exception:
        pass

    try:
        parsed = _parse_basic_yaml(raw)
        if isinstance(parsed, dict):
            return parsed, None
        return None, f"Spec file '{path_str}' could not be parsed as an OpenAPI object."
    except Exception as exc:
        return None, f"Failed to parse spec '{path_str}': {exc}"


def _resolve_ref(spec: dict[str, Any], obj: Any, _depth: int = 0) -> Any:
    if _depth > 16 or not isinstance(obj, dict):
        return obj
    ref = obj.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return obj
    current: Any = spec
    for token in ref[2:].split("/"):
        key = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and key in current:
            current = current[key]
        else:
            return obj
    return _resolve_ref(spec, current, _depth + 1)


def _extract_methods(path_item: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(path_item, dict):
        return {}
    methods: dict[str, dict[str, Any]] = {}
    for key, value in path_item.items():
        low = str(key).lower()
        if low in HTTP_METHODS and isinstance(value, dict):
            methods[low] = value
    return methods


def _collect_parameters(
    spec: dict[str, Any],
    path_item: dict[str, Any],
    operation: dict[str, Any],
) -> dict[tuple[str, str], dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for container in (path_item, operation):
        raw_params = container.get("parameters")
        if not isinstance(raw_params, list):
            continue
        for raw_param in raw_params:
            param = _resolve_ref(spec, raw_param)
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            location = param.get("in")
            if isinstance(name, str) and isinstance(location, str):
                merged[(name, location)] = param
    return merged


def _extract_json_schema(spec: dict[str, Any], container: Any) -> dict[str, Any]:
    resolved = _resolve_ref(spec, container)
    if not isinstance(resolved, dict):
        return {}
    content = resolved.get("content")
    if not isinstance(content, dict):
        return {}
    app_json = content.get("application/json")
    if not isinstance(app_json, dict):
        return {}
    schema = _resolve_ref(spec, app_json.get("schema"))
    return schema if isinstance(schema, dict) else {}


def _extract_response_schema(
    spec: dict[str, Any],
    operation: dict[str, Any],
    status: str,
) -> dict[str, Any]:
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return {}
    resp = responses.get(status)
    if resp is None and status.isdigit():
        resp = responses.get(int(status))
    return _extract_json_schema(spec, resp)


def _schema_properties(spec: dict[str, Any], schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw_props = schema.get("properties")
    if not isinstance(raw_props, dict):
        return {}
    props: dict[str, dict[str, Any]] = {}
    for prop_name, prop_def in raw_props.items():
        resolved = _resolve_ref(spec, prop_def)
        if isinstance(resolved, dict):
            props[str(prop_name)] = resolved
    return props


def _has_security(spec: dict[str, Any], operation: dict[str, Any]) -> bool:
    sec = operation["security"] if "security" in operation else spec.get("security")
    if not isinstance(sec, list) or not sec:
        return False
    return any(isinstance(entry, dict) and len(entry) > 0 for entry in sec)


def _fail_closed(message: str) -> OpenAPIDiffReport:
    return OpenAPIDiffReport(
        breaking_changes_count=0,
        security_warnings_count=0,
        recommended_bump="none",
        gate_status="FAIL_CLOSED",
        changes=[
            APIChange(
                rule_id="API-INVALID-SPEC",
                severity="warning",
                path="",
                method=None,
                message=message,
            )
        ],
    )


def diff_openapi_specs(
    old_spec: dict[str, Any] | None,
    new_spec: dict[str, Any] | None,
) -> OpenAPIDiffReport:
    if not isinstance(old_spec, dict) or not isinstance(old_spec.get("paths"), dict):
        return _fail_closed("base_spec must be an OpenAPI object containing a 'paths' mapping.")
    if not isinstance(new_spec, dict) or not isinstance(new_spec.get("paths"), dict):
        return _fail_closed("head_spec must be an OpenAPI object containing a 'paths' mapping.")

    old_paths: dict[str, Any] = old_spec["paths"]
    new_paths: dict[str, Any] = new_spec["paths"]
    changes: list[APIChange] = []

    for path in sorted(set(old_paths) - set(new_paths)):
        changes.append(
            APIChange(
                rule_id="API-REMOVED-PATH",
                severity="breaking",
                path=path,
                method=None,
                message=f"Path '{path}' was removed.",
            )
        )

    for path in sorted(set(new_paths) - set(old_paths)):
        changes.append(
            APIChange(
                rule_id="API-ADDED-PATH",
                severity="info",
                path=path,
                method=None,
                message=f"Path '{path}' was added.",
            )
        )

    for path in sorted(set(old_paths) & set(new_paths)):
        old_path_item = old_paths[path] if isinstance(old_paths[path], dict) else {}
        new_path_item = new_paths[path] if isinstance(new_paths[path], dict) else {}
        old_methods = _extract_methods(old_path_item)
        new_methods = _extract_methods(new_path_item)

        for method in HTTP_METHODS:
            in_old = method in old_methods
            in_new = method in new_methods
            method_upper = method.upper()

            if in_old and not in_new:
                changes.append(
                    APIChange(
                        rule_id="API-REMOVED-METHOD",
                        severity="breaking",
                        path=path,
                        method=method_upper,
                        message=f"Method {method_upper} was removed from '{path}'.",
                    )
                )
                continue

            if not in_old and in_new:
                changes.append(
                    APIChange(
                        rule_id="API-ADDED-METHOD",
                        severity="info",
                        path=path,
                        method=method_upper,
                        message=f"Method {method_upper} was added to '{path}'.",
                    )
                )
                continue

            if not (in_old and in_new):
                continue

            old_op = old_methods[method]
            new_op = new_methods[method]

            old_params = _collect_parameters(old_spec, old_path_item, old_op)
            new_params = _collect_parameters(new_spec, new_path_item, new_op)
            for key in sorted(new_params):
                new_param = new_params[key]
                if not bool(new_param.get("required", False)):
                    continue
                old_param = old_params.get(key)
                param_name, param_in = key
                if old_param is None:
                    changes.append(
                        APIChange(
                            rule_id="API-NEW-REQUIRED-PARAM",
                            severity="breaking",
                            path=path,
                            method=method_upper,
                            message=(
                                f"New required {param_in} parameter '{param_name}' "
                                f"added to {method_upper} '{path}'."
                            ),
                        )
                    )
                elif not bool(old_param.get("required", False)):
                    changes.append(
                        APIChange(
                            rule_id="API-NEW-REQUIRED-PARAM",
                            severity="breaking",
                            path=path,
                            method=method_upper,
                            message=(
                                f"Parameter '{param_name}' ({param_in}) changed from optional "
                                f"to required on {method_upper} '{path}'."
                            ),
                        )
                    )

            old_req_schema = _extract_json_schema(old_spec, old_op.get("requestBody"))
            new_req_schema = _extract_json_schema(new_spec, new_op.get("requestBody"))

            old_req_required = {
                str(f) for f in (old_req_schema.get("required") or []) if isinstance(f, str)
            }
            new_req_required = {
                str(f) for f in (new_req_schema.get("required") or []) if isinstance(f, str)
            }
            for field_name in sorted(new_req_required - old_req_required):
                changes.append(
                    APIChange(
                        rule_id="API-NEW-REQUIRED-BODY-FIELD",
                        severity="breaking",
                        path=path,
                        method=method_upper,
                        message=(
                            f"New required request body field '{field_name}' "
                            f"on {method_upper} '{path}'."
                        ),
                    )
                )

            old_req_props = _schema_properties(old_spec, old_req_schema)
            new_req_props = _schema_properties(new_spec, new_req_schema)
            for prop_name in sorted(set(old_req_props) & set(new_req_props)):
                old_type = old_req_props[prop_name].get("type")
                new_type = new_req_props[prop_name].get("type")
                if old_type != new_type:
                    changes.append(
                        APIChange(
                            rule_id="API-FIELD-TYPE-CHANGED",
                            severity="breaking",
                            path=path,
                            method=method_upper,
                            message=(
                                f"Request body field '{prop_name}' type changed from "
                                f"'{old_type}' to '{new_type}' on {method_upper} '{path}'."
                            ),
                        )
                    )

            for status in SUCCESS_STATUSES:
                old_resp_schema = _extract_response_schema(old_spec, old_op, status)
                new_resp_schema = _extract_response_schema(new_spec, new_op, status)
                old_resp_props = _schema_properties(old_spec, old_resp_schema)
                new_resp_props = _schema_properties(new_spec, new_resp_schema)

                if old_resp_props and new_resp_schema:
                    for prop_name in sorted(set(old_resp_props) - set(new_resp_props)):
                        changes.append(
                            APIChange(
                                rule_id="API-REMOVED-RESPONSE-FIELD",
                                severity="breaking",
                                path=path,
                                method=method_upper,
                                message=(
                                    f"Response ({status}) field '{prop_name}' was removed "
                                    f"from {method_upper} '{path}'."
                                ),
                            )
                        )

                for prop_name in sorted(set(old_resp_props) & set(new_resp_props)):
                    old_type = old_resp_props[prop_name].get("type")
                    new_type = new_resp_props[prop_name].get("type")
                    if old_type != new_type:
                        changes.append(
                            APIChange(
                                rule_id="API-FIELD-TYPE-CHANGED",
                                severity="breaking",
                                path=path,
                                method=method_upper,
                                message=(
                                    f"Response ({status}) field '{prop_name}' type changed from "
                                    f"'{old_type}' to '{new_type}' on {method_upper} '{path}'."
                                ),
                            )
                        )

    servers = new_spec.get("servers")
    if isinstance(servers, list):
        for server in servers:
            if not isinstance(server, dict):
                continue
            url = server.get("url")
            if not isinstance(url, str):
                continue
            parsed = urlparse(url.strip())
            if parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() not in LOCAL_HOSTS:
                changes.append(
                    APIChange(
                        rule_id="API-SECURITY-HTTP-SERVER",
                        severity="warning",
                        path=url.strip(),
                        method=None,
                        message=f"Server URL '{url.strip()}' uses insecure HTTP instead of HTTPS.",
                    )
                )

    for path in sorted(new_paths):
        new_methods = _extract_methods(new_paths[path])
        for method in MUTATION_METHODS:
            if method not in new_methods:
                continue
            if not _has_security(new_spec, new_methods[method]):
                changes.append(
                    APIChange(
                        rule_id="API-SECURITY-UNAUTH-MUTATION",
                        severity="warning",
                        path=path,
                        method=method.upper(),
                        message=(
                            f"Mutating endpoint {method.upper()} '{path}' has no security "
                            f"requirement defined."
                        ),
                    )
                )

    breaking_count = sum(1 for c in changes if c.severity == "breaking")
    warning_count = sum(1 for c in changes if c.severity == "warning")
    security_count = sum(1 for c in changes if c.rule_id.startswith("API-SECURITY-"))
    additions_count = sum(1 for c in changes if c.severity == "info")

    if breaking_count > 0:
        recommended_bump = "major"
    elif additions_count > 0:
        recommended_bump = "minor"
    elif warning_count > 0:
        recommended_bump = "patch"
    else:
        recommended_bump = "none"

    gate_status = "PASS" if breaking_count == 0 and warning_count == 0 else "WARN"

    return OpenAPIDiffReport(
        breaking_changes_count=breaking_count,
        security_warnings_count=security_count,
        recommended_bump=recommended_bump,
        gate_status=gate_status,
        changes=changes,
    )


def _escape_gh_cmd(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _write_github_output(outputs: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        for key, value in outputs.items():
            if "\n" in value or "\r" in value:
                delim = f"EOF_{uuid.uuid4().hex}"
                fh.write(f"{key}<<{delim}\n{value}\n{delim}\n")
            else:
                fh.write(f"{key}={value}\n")


def _write_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write(markdown + "\n")


def _build_summary_markdown(
    base_spec_path: str,
    head_spec_path: str,
    report: OpenAPIDiffReport,
    verdict: str,
) -> str:
    icon = {"PASS": "✅", "WARN": "⚠️", "BLOCK": "🛑", "FAIL_CLOSED": "❌"}.get(verdict, "ℹ️")
    lines = [
        f"## {icon} OpenAPI Breaking-Diff Gate — `{verdict}`",
        "",
        f"- **Base spec**: `{base_spec_path}`",
        f"- **Head spec**: `{head_spec_path}`",
        f"- **Recommended SemVer bump**: `{report.recommended_bump}`",
        f"- **Breaking changes**: `{report.breaking_changes_count}` · **Security warnings**: `{report.security_warnings_count}`",
        "",
    ]

    if not report.changes:
        lines.append("No breaking changes, security warnings, or schema diffs detected.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Method | Path | Details |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for c in report.changes:
            method = f"`{c.method}`" if c.method else "—"
            path = f"`{c.path}`" if c.path else "—"
            msg = c.message.replace("|", "\\|")
            lines.append(f"| **{c.severity.upper()}** | `{c.rule_id}` | {method} | {path} | {msg} |")

    lines.extend(
        [
            "",
            "_Powered by [OpenAPI Breaking-Diff Gate](https://apify.com/pricegate/pricegate-9) — zero-retention deterministic contract diff._",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    base_spec_path = os.environ.get("INPUT_BASE_SPEC", "").strip()
    head_spec_path = os.environ.get("INPUT_HEAD_SPEC", "").strip()
    fail_on_breaking = os.environ.get("INPUT_FAIL_ON_BREAKING", "true").strip().lower() in (
        "true",
        "1",
        "yes",
    )

    old_spec, old_err = load_spec(base_spec_path)
    new_spec, new_err = load_spec(head_spec_path)

    if old_err:
        report = _fail_closed(old_err)
    elif new_err:
        report = _fail_closed(new_err)
    else:
        report = diff_openapi_specs(old_spec, new_spec)

    if report.gate_status == "FAIL_CLOSED":
        verdict = "FAIL_CLOSED"
    elif report.breaking_changes_count > 0 and fail_on_breaking:
        verdict = "BLOCK"
    elif report.breaking_changes_count > 0 or report.security_warnings_count > 0:
        verdict = "WARN"
    else:
        verdict = "PASS"

    for c in report.changes:
        if c.severity == "breaking" or report.gate_status == "FAIL_CLOSED":
            msg = _escape_gh_cmd(c.message)
            print(f"::error file={head_spec_path},title={c.rule_id}::{msg}")
        elif c.severity == "warning":
            msg = _escape_gh_cmd(c.message)
            print(f"::warning file={head_spec_path},title={c.rule_id}::{msg}")

    summary_md = _build_summary_markdown(base_spec_path, head_spec_path, report, verdict)
    _write_step_summary(summary_md)
    _write_github_output(
        {
            "semver_bump": report.recommended_bump,
            "breaking_count": str(report.breaking_changes_count),
            "security_count": str(report.security_warnings_count),
            "verdict": verdict,
        }
    )

    print(
        f"OpenAPI Breaking-Diff Gate: verdict={verdict} semver_bump={report.recommended_bump} "
        f"breaking={report.breaking_changes_count} security={report.security_warnings_count}"
    )
    return 1 if verdict in ("BLOCK", "FAIL_CLOSED") else 0


if __name__ == "__main__":
    sys.exit(main())
