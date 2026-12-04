# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Write tools: metadata edits and new submissions, both previewed first, and the
history of writes. Every DSpace call carries the user's own token, so DSpace
decides what the user may change.

Preview / confirm: a preview computes the change without writing it and stores it
under a single-use confirmation token (bound to the grant, valid confirm_ttl
seconds). The apply tool takes only that token, so what gets written is exactly
what the human was shown.
"""

import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from . import metadata as md
from .config import Settings
from .dspace import DSpaceAuthError, DSpaceClient, DSpaceError
from .files import FileBlob, FileInputError, fetch_url, from_base64
from .store import Store
from .tools import DSpaceTools, ui_url

logger = logging.getLogger(__name__)

MAX_BATCH = 100
MAX_VOCABULARY = 100
LICENSE_EXCERPT = 1500
# DSpace validation messages of the submission that the final confirmation fixes itself.
SELF_FIXED_ERRORS = ("error.validation.license.required", "error.validation.license.notgranted")


class ItemEdit(BaseModel):
    item: str = Field(description="Item UUID, handle or DSpace URL")
    changes: list[md.MetadataChange] = Field(min_length=1, description="Changes to this item, applied in order")


class NewValue(BaseModel):
    field: str = Field(description="Metadata field from describe_submission_form, e.g. dc.title")
    value: str
    language: str | None = Field(None, description="Language code of the value, e.g. en, pl (optional)")


@dataclass
class Actor:
    """Who is writing: the grant's user and client, and the DSpace token to use."""

    grant_id: str
    token: str
    eperson_id: str
    email: str | None
    name: str | None
    client_id: str
    client_name: str | None

    def audit_fields(self) -> dict[str, Any]:
        return {
            "eperson_id": self.eperson_id,
            "email": self.email,
            "client_id": self.client_id,
            "client_name": self.client_name,
        }


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_since(value: str) -> float:
    """Timestamp of an ISO date or time; without a zone it is UTC."""
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"since must be an ISO date or time, e.g. 2026-12-01: {value!r}") from None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()


def section_values(sections: dict[str, Any]) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Metadata held by the submission-form sections of a workspace item."""
    out = {}
    for sid, data in (sections or {}).items():
        if isinstance(data, dict) and all(isinstance(v, list) for v in data.values()) and "." in "".join(data):
            out[sid] = data
    return out


def submission_ops(
    values: list[NewValue], field_sections: dict[str, str], current: dict[str, dict[str, list]]
) -> list[dict[str, Any]]:
    """PATCH operations that set the given fields of a workspace item (whole fields)."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for v in values:
        entry: dict[str, Any] = {"value": v.value}
        if v.language:
            entry["language"] = v.language
        grouped.setdefault(v.field, []).append(entry)
    ops = []
    for field, vals in grouped.items():
        section = field_sections[field]
        path = f"/sections/{section}/{field}"
        if current.get(section, {}).get(field):
            ops.append({"op": "remove", "path": path})
        ops.append({"op": "add", "path": path, "value": vals})
    return ops


def check_submission_fields(values: list[NewValue], field_sections: dict[str, str]) -> None:
    unknown = sorted({v.field for v in values if v.field not in field_sections})
    if unknown:
        raise ValueError(
            f"not in this collection's submission form: {', '.join(unknown)}. "
            f"Fields of the form: {', '.join(sorted(field_sections))}"
        )
    empty = [v.field for v in values if not v.value.strip()]
    if empty:
        raise ValueError(f"empty value for {', '.join(empty)}")


class WriteTools:
    def __init__(self, dspace: DSpaceClient, store: Store, settings: Settings, reader: DSpaceTools):
        self.dspace = dspace
        self.store = store
        self.settings = settings
        self.reader = reader
        self.public_url = settings.dspace_public_url.rstrip("/")

    # --- Metadata edits ---------------------------------------------------------

    async def _item(self, token: str, uuid: str) -> dict[str, Any]:
        return await self.dspace.get(f"api/core/items/{uuid}", token, {"projection": "allLanguages"})

    async def preview_edit(self, actor: Actor, edits: list[ItemEdit]) -> dict[str, Any]:
        if len(edits) > MAX_BATCH:
            raise ValueError(f"at most {MAX_BATCH} items per preview; split the batch")
        planned, skipped, unchanged, seen = [], [], [], set()
        for edit in edits:
            try:
                uuid = await self.reader.resolve(actor.token, edit.item)
                if uuid in seen:
                    raise md.ChangeError("item given twice; put all its changes in one entry")
                seen.add(uuid)
                data = await self._item(actor.token, uuid)
                before = md.normalize(data.get("metadata"))
                after = md.apply_changes(before, edit.changes)
            except DSpaceAuthError:
                raise
            except (md.ChangeError, ValueError, DSpaceError) as exc:
                skipped.append({"item": edit.item, "error": str(exc)})
                continue
            changes = md.diff(before, after)
            label = {"item": uuid, "handle": data.get("handle"), "title": data.get("name")}
            if not changes:
                unchanged.append(label)
                continue
            fields = [c["field"] for c in changes]
            planned.append(
                {
                    **label,
                    "before": {f: before.get(f, []) for f in fields},
                    "after": {f: after.get(f, []) for f in fields},
                    "changes": changes,
                }
            )
        out: dict[str, Any] = {
            "items": [
                {"item": p["item"], "handle": p["handle"], "title": p["title"], "changes": p["changes"],
                 "diff": md.diff_lines(p["changes"])}
                for p in planned
            ],
            "skipped": skipped,
            "unchanged": unchanged,
        }
        if not planned:
            out["message"] = "Nothing to change."
            return out
        token, expires = self.store.create_confirmation(actor.grant_id, "edit", {"items": planned},
                                                        self.settings.confirm_ttl)
        out["confirm_token"] = token
        out["expires_at"] = iso(expires)
        out["next"] = (
            "Nothing has been written yet. Show these changes (the diff of every item) to the user and ask "
            "for approval. Only after the user approves, call apply_metadata_edit with confirm_token."
        )
        return out

    async def apply_edit(self, actor: Actor, confirm_token: str) -> dict[str, Any]:
        payload = self._confirmation(actor, confirm_token, "edit")
        results = []
        for p in payload["items"]:
            results.append(await self._apply_one(actor, p))
        counts = {r: sum(1 for x in results if x["result"] == r) for r in ("ok", "conflict", "error")}
        return {"summary": counts, "results": results}

    async def _apply_one(self, actor: Actor, p: dict[str, Any]) -> dict[str, Any]:
        uuid = p["item"]
        fields = list(p["after"].keys() | p["before"].keys())
        changes = p["changes"]
        audit = {**actor.audit_fields(), "tool": "apply_metadata_edit", "item_uuid": uuid, "handle": p.get("handle"),
                 "diff": changes}
        try:
            data = await self._item(actor.token, uuid)
        except DSpaceError as exc:
            self.store.audit(**audit, result="error", error=str(exc))
            return {"item": uuid, "result": "error", "error": str(exc)}
        current = md.normalize(data.get("metadata"))
        if any(current.get(f, []) != p["before"].get(f, []) for f in fields):
            msg = "the item changed since the preview; make a new preview"
            self.store.audit(**audit, before=current, result="conflict", error=msg)
            return {"item": uuid, "result": "conflict", "error": msg}
        target = {**{f: v for f, v in current.items() if f not in fields}, **{f: v for f, v in p["after"].items() if v}}
        ops = md.build_patch(current, target)
        if self.settings.provenance:
            who = f"{actor.name or ''} ({actor.email})".strip()
            ops.append(md.provenance_op(
                f"Metadata edited via MCP by {who} using {actor.client_name or actor.client_id} "
                f"on {iso(time.time())}. Fields: {', '.join(sorted(fields))}."
            ))
        try:
            await self.dspace.patch(f"api/core/items/{uuid}", actor.token, ops)
        except DSpaceError as exc:
            self.store.audit(**audit, before=current, result="error", error=str(exc), details={"patch": ops})
            return {"item": uuid, "result": "error", "error": str(exc)}
        try:
            after = md.normalize((await self._item(actor.token, uuid)).get("metadata"))
        except DSpaceError as exc:
            logger.warning("Re-reading item %s after the edit failed: %s", uuid, exc)
            after = target
        audit_id = self.store.audit(**audit, before=current, after=after, result="ok", details={"patch": ops})
        return {"item": uuid, "handle": p.get("handle"), "result": "ok", "history_id": audit_id,
                "diff": md.diff_lines(changes)}

    def _confirmation(self, actor: Actor, token: str, kind: str) -> dict[str, Any]:
        try:
            return self.store.use_confirmation(token, actor.grant_id, kind)
        except LookupError as exc:
            raise ValueError(str(exc)) from None

    # --- Collections and submission forms ------------------------------------------

    async def list_collections(self, token: str, query: str | None, page: int, size: int) -> dict[str, Any]:
        params: dict[str, Any] = {"page": page, "size": size}
        if query:
            params["query"] = query
        data = await self.dspace.get("api/core/collections/search/findSubmitAuthorized", token, params)
        colls = []
        for c in data.get("_embedded", {}).get("collections", []):
            entry = {"uuid": c.get("uuid"), "name": c.get("name"), "handle": c.get("handle")}
            etype = (c.get("metadata", {}).get("dspace.entity.type") or [{}])[0].get("value")
            if etype:
                entry["entityType"] = etype
            colls.append(entry)
        return {"total": data.get("page", {}).get("totalElements", len(colls)), "collections": colls}

    async def _definition(self, token: str, collection_uuid: str) -> dict[str, Any]:
        return await self.dspace.get(
            "api/config/submissiondefinitions/search/findByCollection", token,
            {"uuid": collection_uuid, "embed": "sections"},
        )

    async def _forms(self, token: str, collection_uuid: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Submission definition and its form sections, each with the form config."""
        definition = await self._definition(token, collection_uuid)
        sections = definition.get("_embedded", {}).get("sections", {}).get("_embedded", {}).get("sections", [])
        forms = []
        for s in sections:
            if s.get("sectionType") != "submission-form":
                continue
            href = s.get("_links", {}).get("config", {}).get("href") or s["id"]
            form_id = urlparse(href).path.rstrip("/").rsplit("/", 1)[-1]
            form = await self.dspace.get(f"api/config/submissionforms/{form_id}", token)
            forms.append({"section": s["id"], "mandatory": s.get("mandatory"), "form": form})
        return {"name": definition.get("name"), "sections": sections}, forms

    @staticmethod
    def field_sections(forms: list[dict[str, Any]]) -> dict[str, str]:
        out: dict[str, str] = {}
        for f in forms:
            for row in f["form"].get("rows", []):
                for field in row.get("fields", []):
                    for sm in field.get("selectableMetadata") or []:
                        out.setdefault(sm["metadata"], f["section"])
        return out

    async def describe_form(self, token: str, collection: str) -> dict[str, Any]:
        uuid = await self.reader.resolve(token, collection)
        coll = await self.dspace.get(f"api/core/collections/{uuid}", token)
        definition, forms = await self._forms(token, uuid)
        vocab_cache: dict[str, Any] = {}
        out_sections = []
        for f in forms:
            fields = []
            for row in f["form"].get("rows", []):
                for field in row.get("fields", []):
                    fields.append(await self._describe_field(token, field, vocab_cache))
            out_sections.append({"section": f["section"], "fields": fields})
        other = [
            {"id": s["id"], "type": s.get("sectionType"), "mandatory": s.get("mandatory")}
            for s in definition["sections"]
            if s.get("sectionType") not in ("submission-form", "collection")
        ]
        return {
            "collection": {"uuid": uuid, "name": coll.get("name"), "handle": coll.get("handle")},
            "submission_definition": definition["name"],
            "forms": out_sections,
            "other_steps": other,
            "notes": [
                ("Fields with required=true must be filled. type_bind: the field applies only when dc.type is one "
                 "of these values."),
                ("input 'name': 'Family name, Given names'. input 'date': YYYY, YYYY-MM or YYYY-MM-DD. "
                 "For fields with allowed_values use one of the values exactly."),
                ("Steps 'upload' and 'license' are handled by prepare_submission (file) and submit_submission "
                 "(the license is accepted when the user confirms). Other steps are left at their defaults."),
            ],
        }

    async def _describe_field(self, token: str, field: dict[str, Any], cache: dict[str, Any]) -> dict[str, Any]:
        sms = field.get("selectableMetadata") or []
        if not sms:
            rel = (field.get("selectableRelationship") or {}).get("relationshipType")
            return {"relationship": rel, "label": field.get("label"), "required": bool(field.get("mandatory")),
                    "note": "entity relationship; not settable through these tools"}
        out: dict[str, Any] = {
            "field": sms[0]["metadata"] if len(sms) == 1 else [sm["metadata"] for sm in sms],
            "label": field.get("label"),
            "required": bool(field.get("mandatory")),
            "repeatable": bool(field.get("repeatable")),
            "input": (field.get("input") or {}).get("type"),
        }
        if len(sms) > 1:
            out["choose_field"] = {sm["metadata"]: sm.get("label") for sm in sms}
        hints = " ".join((field.get("hints") or "").split())
        if hints:
            out["hints"] = hints
        if field.get("typeBind"):
            out["type_bind"] = field["typeBind"]
        if field.get("languageCodes"):
            out["languages"] = [lc.get("code") for lc in field["languageCodes"]]
        vocab = next((sm.get("controlledVocabulary") for sm in sms if sm.get("controlledVocabulary")), None)
        if vocab:
            if vocab not in cache:
                try:
                    data = await self.dspace.get(f"api/submission/vocabularies/{vocab}/entries", token,
                                                 {"size": MAX_VOCABULARY})
                    entries = data.get("_embedded", {}).get("entries", [])
                    cache[vocab] = ([(e.get("value"), e.get("display")) for e in entries],
                                    data.get("page", {}).get("totalElements"))
                except DSpaceError as exc:
                    logger.info("Vocabulary %s not readable: %s", vocab, exc)
                    cache[vocab] = ([], None)
            values, total = cache[vocab]
            out["vocabulary"] = vocab
            if values:
                key = "allowed_values" if any(sm.get("closed") for sm in sms) else "suggested_values"
                out[key] = [v for v, _ in values]
                labels = {v: d for v, d in values if d and d != v}
                if labels:
                    out["value_labels"] = labels
                if total and total > len(values):
                    out["values_truncated"] = f"{len(values)} of {total} shown"
        return out

    # --- File inputs ------------------------------------------------------------------

    def create_upload_link(self, actor: Actor) -> dict[str, Any]:
        upload_id, token, expires = self.store.create_upload(actor.grant_id, self.settings.upload_link_ttl)
        url = f"{self.settings.mcp_public_url}/upload/{token}"
        return {
            "upload_id": upload_id,
            "upload_url": url,
            "expires_at": iso(expires),
            "max_size_mb": self.settings.max_file_bytes // (1024 * 1024),
            "next": "Give the user upload_url as a clickable link and ask them to drop the file there. When they "
            "say it is uploaded, call prepare_submission with upload_id.",
        }

    async def _take_file(self, actor: Actor, file_base64: str | None, file_url: str | None, upload_id: str | None,
                         file_name: str | None, mimetype: str | None) -> FileBlob | None:
        given = [x for x in (file_base64, file_url, upload_id) if x]
        if len(given) > 1:
            raise ValueError("give only one of file_base64, file_url, upload_id")
        directory = self.settings.upload_dir
        try:
            if file_base64:
                return from_base64(file_base64, file_name, mimetype, self.settings.max_base64_bytes, directory)
            if file_url:
                return await fetch_url(file_url, file_name, self.settings.max_file_bytes, directory,
                                       allow_private=self.settings.fetch_allow_private)
        except FileInputError as exc:
            raise ValueError(str(exc)) from None
        if upload_id:
            row = self.store.get_upload(upload_id)
            if row is None or row["grant_id"] != actor.grant_id:
                raise ValueError(f"unknown upload_id {upload_id}")
            if row["consumed"]:
                raise ValueError(f"upload {upload_id} was already used; create a new upload link")
            if not row["uploaded"] or not row["path"]:
                if row["expires"] < time.time():
                    raise ValueError(f"upload link {upload_id} expired before a file was uploaded; create a new one")
                raise ValueError(
                    f"no file uploaded yet for {upload_id}. Ask the user to open the upload link and upload the "
                    "file, then call again."
                )
            return FileBlob(row["path"], file_name or row["name"], mimetype or row["mimetype"], row["size"])
        return None

    # --- Submissions --------------------------------------------------------------------

    async def _workspace_item(self, token: str, ws_id: int | str) -> dict[str, Any]:
        return await self.dspace.get(f"api/submission/workspaceitems/{ws_id}", token,
                                     {"embed": ["item", "collection"]})

    async def prepare_submission(
        self,
        actor: Actor,
        collection: str | None,
        workspace_item: int | None,
        values: list[NewValue],
        file_base64: str | None,
        file_url: str | None,
        upload_id: str | None,
        file_name: str | None,
        mimetype: str | None,
    ) -> dict[str, Any]:
        token = actor.token
        if workspace_item is None and not collection:
            raise ValueError("give collection (for a new submission) or workspace_item (to update a draft)")
        ws = None
        if workspace_item is not None:
            ws = await self._workspace_item(token, workspace_item)
            coll_uuid = (ws.get("_embedded", {}).get("collection") or {}).get("uuid") or ws["sections"].get("collection")
        else:
            coll_uuid = await self.reader.resolve(token, collection)
        _, forms = await self._forms(token, coll_uuid)
        field_sections = self.field_sections(forms)
        check_submission_fields(values, field_sections)
        blob = await self._take_file(actor, file_base64, file_url, upload_id, file_name, mimetype)
        created = ws is None
        done = False
        try:
            if created:
                try:
                    ws = await self.dspace.post_json(
                        "api/submission/workspaceitems", token,
                        params={"owningCollection": coll_uuid, "embed": ["item", "collection"]},
                    )
                except DSpaceError as exc:
                    self.store.audit(**actor.audit_fields(), tool="prepare_submission", result="error",
                                     error=str(exc), details={"collection": coll_uuid})
                    raise
            ws_id = ws["id"]
            try:
                ops = submission_ops(values, field_sections, section_values(ws.get("sections")))
                if ops:
                    await self.dspace.patch(f"api/submission/workspaceitems/{ws_id}", token, ops)
                if blob:
                    with open(blob.path, "rb") as fh:
                        await self.dspace.post_file(f"api/submission/workspaceitems/{ws_id}", token, blob.name, fh,
                                                    blob.mimetype)
            except DSpaceError as exc:
                note = f" (draft workspace item {ws_id} exists; fix and call again with workspace_item={ws_id})"
                self._audit_submission(actor, "prepare_submission", ws, result="error", error=str(exc))
                raise DSpaceError(str(exc) + note, exc.status) from None
            done = True
        finally:
            # A file from an upload link stays available for a retry until it was attached.
            if blob and (done or not upload_id):
                blob.discard()
            if done and upload_id:
                self.store.consume_upload(upload_id)
                self.store.clear_upload_path(upload_id)
        ws = await self._workspace_item(token, ws_id)
        preview = await self._submission_preview(token, ws)
        self._audit_submission(actor, "prepare_submission", ws, result="ok",
                               details={"created": created, "fields": sorted({v.field for v in values}),
                                        "file": {"name": blob.name, "size": blob.size} if blob else None})
        if preview["errors"]:
            preview["next"] = (
                "DSpace reports missing or invalid data (errors). Fix it by calling prepare_submission again with "
                f"workspace_item={ws_id} and the missing fields or file. Nothing is submitted yet."
            )
            return preview
        confirm, expires = self.store.create_confirmation(
            actor.grant_id, "submit", {"workspace_item": ws_id, "item": preview["item"]}, self.settings.confirm_ttl
        )
        preview["confirm_token"] = confirm
        preview["expires_at"] = iso(expires)
        preview["next"] = (
            "The draft is saved in the user's DSpace workspace but NOT submitted. Show the user this preview "
            "(metadata, files, collection, license excerpt). Only after the user approves, call submit_submission "
            "with confirm_token: that accepts the collection's deposit license on the user's behalf and submits."
        )
        return preview

    async def _submission_preview(self, token: str, ws: dict[str, Any]) -> dict[str, Any]:
        item = ws.get("_embedded", {}).get("item") or {}
        coll = ws.get("_embedded", {}).get("collection") or {}
        sections = ws.get("sections") or {}
        meta: dict[str, Any] = {}
        for data in section_values(sections).values():
            for field, vals in data.items():
                meta[field] = [md.show(md.normalize_value(v)) for v in vals]
        files = [
            {"name": (f.get("metadata", {}).get("dc.title") or [{}])[0].get("value"), "size": f.get("sizeBytes"),
             "format": (f.get("format") or {}).get("mimetype")}
            for f in (sections.get("upload") or {}).get("files", [])
        ]
        errors = [
            {"error": e.get("message"), "paths": e.get("paths")}
            for e in ws.get("errors") or []
            if e.get("message") not in SELF_FIXED_ERRORS
        ]
        out: dict[str, Any] = {
            "workspace_item": ws.get("id"),
            "item": item.get("uuid"),
            "collection": {"uuid": coll.get("uuid"), "name": coll.get("name"), "handle": coll.get("handle")},
            "metadata": meta,
            "files": files,
            "errors": errors,
            "draft_url": f"{self.public_url}/workspaceitems/{ws.get('id')}/edit",
        }
        if "license" in sections and coll.get("uuid"):
            try:
                lic = await self.dspace.get(f"api/core/collections/{coll['uuid']}/license", token)
                text = " ".join((lic.get("text") or "").split())
                out["license_excerpt"] = text[:LICENSE_EXCERPT] + ("…" if len(text) > LICENSE_EXCERPT else "")
            except DSpaceError as exc:
                logger.info("License of collection %s not readable: %s", coll.get("uuid"), exc)
        return out

    def _audit_submission(self, actor: Actor, tool: str, ws: dict[str, Any], result: str, error: str | None = None,
                          details: dict[str, Any] | None = None, after: Any = None) -> int:
        item = (ws.get("_embedded", {}) or {}).get("item") or {}
        if after is None and item.get("metadata"):
            after = md.normalize(item["metadata"])
        return self.store.audit(**actor.audit_fields(), tool=tool, item_uuid=item.get("uuid"),
                                handle=item.get("handle"), workspace_item=str(ws.get("id")), after=after,
                                result=result, error=error, details=details)

    async def submit(self, actor: Actor, confirm_token: str) -> dict[str, Any]:
        payload = self._confirmation(actor, confirm_token, "submit")
        token = actor.token
        ws_id = payload["workspace_item"]
        ws = await self._workspace_item(token, ws_id)
        if "license" in (ws.get("sections") or {}) and not ws["sections"]["license"].get("granted"):
            await self.dspace.patch(f"api/submission/workspaceitems/{ws_id}", token,
                                    [{"op": "add", "path": "/sections/license/granted", "value": "true"}])
            ws = await self._workspace_item(token, ws_id)
        if ws.get("errors"):
            errors = [{"error": e.get("message"), "paths": e.get("paths")} for e in ws["errors"]]
            self._audit_submission(actor, "submit_submission", ws, "error", error=f"validation: {errors}")
            raise ValueError(f"DSpace still reports errors, not submitted: {errors}. "
                             f"Fix them with prepare_submission(workspace_item={ws_id}).")
        self_href = ws.get("_links", {}).get("self", {}).get("href")
        try:
            wf = await self.dspace.post_uri_list("api/workflow/workflowitems", token, [self_href])
        except DSpaceError as exc:
            self._audit_submission(actor, "submit_submission", ws, "error", error=str(exc))
            raise
        item_uuid = payload["item"]
        out: dict[str, Any] = {"item": item_uuid}
        item: dict[str, Any] = {}
        try:
            item = await self._item(token, item_uuid)
        except DSpaceError as exc:
            logger.info("Submitted item %s not readable by the submitter: %s", item_uuid, exc)
        if wf and wf.get("id") is not None:
            out.update(status="in_workflow", workflow_item=wf["id"],
                       message="Submitted. The item waits for review in the collection's workflow.")
        elif item.get("inArchive"):
            out.update(status="archived", message="Deposited: the collection has no review workflow.")
        else:
            out.update(status="submitted")
        if item.get("handle"):
            out["handle"] = item["handle"]
        if item:
            out["url"] = ui_url(self.public_url, item)
        after = md.normalize(item.get("metadata")) if item else None
        ws_record = {"id": ws_id, "_embedded": {"item": {"uuid": item_uuid, "handle": item.get("handle"),
                                                          "metadata": (ws.get("_embedded", {}).get("item") or {})
                                                          .get("metadata")}}}
        out["history_id"] = self._audit_submission(
            actor, "submit_submission", ws_record, "ok", after=after,
            details={"status": out["status"], "workflow_item": out.get("workflow_item")},
        )
        return out

    # --- History ---------------------------------------------------------------------------

    async def is_admin(self, token: str) -> bool:
        sites = await self.dspace.get("api/core/sites", token)
        site = (sites.get("_embedded", {}).get("sites") or [{}])[0]
        uri = site.get("_links", {}).get("self", {}).get("href")
        if not uri:
            return False
        data = await self.dspace.get("api/authz/authorizations/search/object", token,
                                     {"uri": uri, "feature": "administratorOf"})
        return data.get("page", {}).get("totalElements", 0) > 0

    async def history(self, actor: Actor, item: str | None, limit: int, offset: int, since: str | None,
                      include_metadata: bool) -> dict[str, Any]:
        admin = await self.is_admin(actor.token)
        uuid = await self.reader.resolve(actor.token, item) if item else None
        since_ts = parse_since(since) if since else None
        rows = self.store.history(item_uuid=uuid, eperson_id=None if admin else actor.eperson_id,
                                  since=since_ts, limit=limit, offset=offset)
        entries = []
        for r in rows:
            e: dict[str, Any] = {
                "id": r["id"], "time": iso(r["ts"]), "user": r["email"], "client": r["client_name"] or r["client_id"],
                "tool": r["tool"], "item": r["item_uuid"], "handle": r["handle"], "result": r["result"],
            }
            if r["workspace_item"]:
                e["workspace_item"] = r["workspace_item"]
            if r["error"]:
                e["error"] = r["error"]
            if r["diff"]:
                e["diff"] = md.diff_lines(r["diff"])
            if include_metadata:
                e["before"], e["after"] = r["before"], r["after"]
            entries.append(e)
        return {
            "scope": "all users (you are an administrator)" if admin else "your own changes only",
            "entries": entries,
            "next_offset": offset + len(rows) if len(rows) == limit else None,
        }
