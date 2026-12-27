"""Load and validate service-playbook specs.

Specs are structured data (one JSON file per service in ``specs/``) describing,
for each AWS service, the behavioural scenarios to hunt, the API-action family
that defines each, and the containment steps. See ``specs/SCHEMA.md``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SPECS_DIR = Path(__file__).parent / "specs"

# The schema is locked at this version (see specs/SCHEMA.md). Specs may omit
# schema_version (v1.0 is assumed); if present it must equal this.
SCHEMA_VERSION = "1.0"

_KINDS = {"common", "hypothetical", "anomaly"}
_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_LOG_SOURCES = {"management", "data"}
_MODES = {"any", "all"}


def available_services() -> list[str]:
    """Service keys that have a spec, sorted."""
    return sorted(p.stem for p in SPECS_DIR.glob("*.json"))


def load_spec(service: str) -> dict[str, Any]:
    """Load one service spec by key. Raises FileNotFoundError if absent."""
    path = SPECS_DIR / f"{service}.json"
    if not path.is_file():
        raise FileNotFoundError(f"No playbook spec for service '{service}'.")
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def validate_spec(spec: dict[str, Any], *, stem: str | None = None) -> list[str]:
    """Return a list of human-readable problems; empty means valid.

    ``stem`` is the filename stem to check ``service`` against (optional).
    """
    errors: list[str] = []

    def req_str(obj: dict, key: str, where: str) -> None:
        if not isinstance(obj.get(key), str) or not obj.get(key):
            errors.append(f"{where}: missing/invalid string '{key}'")

    for key in ("service", "event_source", "display_name", "description"):
        req_str(spec, key, "top-level")

    if "schema_version" in spec and spec.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"top-level: schema_version must be '{SCHEMA_VERSION}' "
            f"(got {spec.get('schema_version')!r})"
        )

    if stem is not None and spec.get("service") != stem:
        errors.append(f"top-level: service '{spec.get('service')}' != filename stem '{stem}'")

    scenarios = spec.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        errors.append("top-level: 'scenarios' must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    for i, sc in enumerate(scenarios):
        where = f"scenario[{i}]"
        if not isinstance(sc, dict):
            errors.append(f"{where}: must be an object")
            continue
        req_str(sc, "id", where)
        req_str(sc, "title", where)
        req_str(sc, "rationale", where)
        sid = sc.get("id")
        if isinstance(sid, str):
            if sid in seen_ids:
                errors.append(f"{where}: duplicate id '{sid}'")
            seen_ids.add(sid)
            where = f"scenario '{sid}'"
        if sc.get("kind") not in _KINDS:
            errors.append(f"{where}: kind must be one of {sorted(_KINDS)}")
        if sc.get("severity") not in _SEVERITIES:
            errors.append(f"{where}: severity must be one of {sorted(_SEVERITIES)}")
        if sc.get("log_source", "management") not in _LOG_SOURCES:
            errors.append(f"{where}: log_source must be one of {sorted(_LOG_SOURCES)}")

        hunt = sc.get("hunt")
        if not isinstance(hunt, dict):
            errors.append(f"{where}: missing 'hunt' object")
        else:
            actions = hunt.get("actions")
            if not isinstance(actions, list) or not actions or not all(
                isinstance(a, str) and a for a in actions
            ):
                errors.append(f"{where}: hunt.actions must be a non-empty list of strings")
            if "prefixes" in hunt and not (
                isinstance(hunt["prefixes"], list)
                and all(isinstance(p, str) for p in hunt["prefixes"])
            ):
                errors.append(f"{where}: hunt.prefixes must be a list of strings")
            if hunt.get("mode", "any") not in _MODES:
                errors.append(f"{where}: hunt.mode must be one of {sorted(_MODES)}")

        containment = sc.get("containment")
        if not isinstance(containment, list) or not containment:
            errors.append(f"{where}: 'containment' must be a non-empty list")
        else:
            for j, c in enumerate(containment):
                cw = f"{where}.containment[{j}]"
                if not isinstance(c, dict):
                    errors.append(f"{cw}: must be an object")
                    continue
                req_str(c, "action", cw)
                req_str(c, "why", cw)
                req_str(c, "cli", cw)
                if not isinstance(c.get("reversible"), bool):
                    errors.append(f"{cw}: 'reversible' must be a boolean")

    return errors


def load_all_specs() -> dict[str, dict[str, Any]]:
    """Load and validate every spec. Raises ValueError on the first invalid one."""
    specs: dict[str, dict[str, Any]] = {}
    for service in available_services():
        spec = load_spec(service)
        problems = validate_spec(spec, stem=service)
        if problems:
            raise ValueError(f"Invalid spec '{service}': " + "; ".join(problems))
        specs[service] = spec
    return specs
