# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Metadata edits: apply a list of changes to an item's metadata, show the diff,
and turn the result into a DSpace JSON Patch. Pure functions, no I/O.

Values are kept as {"value", "language", "authority", "confidence"} dicts, as
DSpace returns them (with ?projection=allLanguages: without it DSpace hides values
in other languages, and positions no longer match the stored ones).

DSpace's item PATCH takes one value per "add" (an array value is cut to its first
element) and has no "test" operation. So a changed field is written as a whole:
"remove /metadata/<field>" then one "add /metadata/<field>/-" per value, unless the
change only appends values, which needs no remove.
"""

import re
from typing import Any, Literal

from pydantic import BaseModel, Field

FIELD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*\.[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)?$")

# Kept by DSpace itself or identifying the object; not editable through this tool.
PROTECTED_FIELDS = frozenset(
    {
        "dc.description.provenance",
        "dc.date.accessioned",
        "dc.date.available",
        "dc.identifier.uri",
        "dspace.entity.type",
    }
)
PROTECTED_PREFIXES = ("relation.",)
PROVENANCE_FIELD = "dc.description.provenance"

Metadata = dict[str, list[dict[str, Any]]]


class ChangeError(ValueError):
    """A change cannot be applied to this item's metadata."""


class MetadataChange(BaseModel):
    op: Literal["add", "replace", "remove"] = Field(
        description="add: a new value; replace: change existing value(s); remove: delete value(s)"
    )
    field: str = Field(description="Metadata field, e.g. dc.contributor.author, dc.title, dc.subject")
    value: str | None = Field(None, description="New value (add, replace)")
    old_value: str | None = Field(
        None, description="replace/remove: the current value to change (every exact match is affected)"
    )
    position: int | None = Field(
        None, ge=0, description="0-based position in the field: which value to replace/remove, or where to add"
    )
    language: str | None = Field(
        None, description="Language code, e.g. 'en', 'pl'. For replace: omit to keep the current one, '' to clear"
    )


def normalize_value(v: dict[str, Any]) -> dict[str, Any]:
    authority = v.get("authority") or None
    return {
        "value": v.get("value") if v.get("value") is not None else "",
        "language": v.get("language") or None,
        "authority": authority,
        "confidence": v.get("confidence", -1) if authority else -1,
    }


def normalize(metadata: dict[str, list[dict[str, Any]]] | None) -> Metadata:
    """DSpace metadata -> sorted dict of normalized value lists; empty values dropped."""
    out: Metadata = {}
    for key in sorted(metadata or {}):
        values = sorted(metadata[key], key=lambda v: v.get("place", 0))
        vals = [normalize_value(v) for v in values if v.get("value") not in (None, "")]
        if vals:
            out[key] = vals
    return out


def check_field(field: str) -> None:
    if not FIELD_RE.match(field):
        raise ChangeError(f"{field!r} is not a metadata field name (schema.element[.qualifier], e.g. dc.title)")
    if field in PROTECTED_FIELDS or field.startswith(PROTECTED_PREFIXES):
        raise ChangeError(f"{field} is maintained by DSpace and cannot be edited here")


def _selected(values: list[dict[str, Any]], change: MetadataChange) -> list[int]:
    if change.position is not None:
        if change.position >= len(values):
            raise ChangeError(f"{change.field} has no value at position {change.position} ({len(values)} values)")
        idx = [change.position]
        if change.old_value is not None and values[change.position]["value"] != change.old_value:
            raise ChangeError(
                f"{change.field}[{change.position}] is {values[change.position]['value']!r}, not {change.old_value!r}"
            )
        return idx
    if change.old_value is not None:
        idx = [i for i, v in enumerate(values) if v["value"] == change.old_value]
        if not idx:
            raise ChangeError(f"{change.field} has no value {change.old_value!r}")
        return idx
    if change.op == "replace" and len(values) == 1:
        return [0]
    if not values:
        raise ChangeError(f"{change.field} has no values")
    raise ChangeError(
        f"{change.field} has {len(values)} values: give old_value or position to say which one to {change.op}"
    )


def apply_changes(metadata: Metadata, changes: list[MetadataChange]) -> Metadata:
    """New metadata after the changes, applied in order. Raises ChangeError."""
    out = {k: [dict(v) for v in vals] for k, vals in metadata.items()}
    for change in changes:
        check_field(change.field)
        values = out.setdefault(change.field, [])
        if any((v.get("authority") or "").startswith("virtual::") for v in values):
            raise ChangeError(f"{change.field} holds values derived from entity relationships; edit the relationship")
        if change.op == "add":
            if not change.value:
                raise ChangeError(f"add {change.field}: value is required")
            new = {"value": change.value, "language": change.language or None, "authority": None, "confidence": -1}
            pos = len(values) if change.position is None else min(change.position, len(values))
            values.insert(pos, new)
        elif change.op == "replace":
            if not change.value:
                raise ChangeError(f"replace {change.field}: value is required (use remove to delete a value)")
            for i in _selected(values, change):
                values[i]["value"] = change.value
                if change.language is not None:
                    values[i]["language"] = change.language or None
        else:
            for i in sorted(_selected(values, change), reverse=True):
                del values[i]
        if not values:
            del out[change.field]
    return out


def show(v: dict[str, Any]) -> str:
    return v["value"] + (f" [{v['language']}]" if v.get("language") else "")


def diff(before: Metadata, after: Metadata) -> list[dict[str, Any]]:
    """Changed fields with their values before and after."""
    out = []
    for field in sorted(set(before) | set(after)):
        old, new = before.get(field, []), after.get(field, [])
        if old != new:
            out.append({"field": field, "before": [show(v) for v in old], "after": [show(v) for v in new]})
    return out


def diff_lines(changes: list[dict[str, Any]]) -> list[str]:
    """A compact text diff for humans: '- field: value' / '+ field: value'."""
    lines = []
    for c in changes:
        removed = [v for v in c["before"] if v not in c["after"]]
        added = [v for v in c["after"] if v not in c["before"]]
        lines += [f"- {c['field']}: {v}" for v in removed] + [f"+ {c['field']}: {v}" for v in added]
        if not removed and not added:
            lines.append(f"~ {c['field']}: order {c['before']} -> {c['after']}")
    return lines


def _patch_value(v: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"value": v["value"]}
    if v.get("language"):
        out["language"] = v["language"]
    if v.get("authority"):  # DSpace refuses an authority on fields that are not authority-controlled
        out["authority"] = v["authority"]
        out["confidence"] = v.get("confidence", -1)
    return out


def build_patch(before: Metadata, after: Metadata) -> list[dict[str, Any]]:
    ops: list[dict[str, Any]] = []
    for field in sorted(set(before) | set(after)):
        old, new = before.get(field, []), after.get(field, [])
        if old == new:
            continue
        path = f"/metadata/{field}"
        if old and new[: len(old)] == old:
            appended = new[len(old):]
        else:
            if old:
                ops.append({"op": "remove", "path": path})
            appended = new
        ops += [{"op": "add", "path": f"{path}/-", "value": _patch_value(v)} for v in appended]
    return ops


def provenance_op(text: str) -> dict[str, Any]:
    # "en", like the provenance DSpace writes itself (REST shows one language by default).
    return {"op": "add", "path": f"/metadata/{PROVENANCE_FIELD}/-", "value": {"value": text, "language": "en"}}


