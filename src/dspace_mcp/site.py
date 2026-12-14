# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""The repository's name, shown to AI clients and on the browser pages.

MCP_SERVER_TITLE wins if set. Otherwise the name comes from DSpace's public REST API:
GET /api/core/sites (anonymous) returns the Site object, whose "name" is DSpace's
dspace.name setting. If the Site also has dc.title values, the one in the page's
language is preferred (DSpace has no per-language dspace.name). Until DSpace answers,
and when it never does, the title is "DSpace repository".

The name is fetched in the background at startup and again every hour, so a renamed
repository shows up without a restart; after a failed fetch it is retried sooner.
"""

import asyncio
import logging
from collections.abc import Callable
from typing import Any

import httpx

from .dspace import DSpaceClient, DSpaceError

logger = logging.getLogger(__name__)

FALLBACK_TITLE = "DSpace repository"


def _lang_matches(value_lang: str | None, lang: str) -> bool:
    return bool(value_lang) and value_lang.lower().replace("-", "_").split("_")[0] == lang


def pick_title(site: dict[str, Any], lang: str) -> str | None:
    """The site's name for a page language: dc.title in that language, dc.title without
    a language, the Site name (dspace.name), any dc.title; None if there is none."""
    titles = [v for v in (site.get("metadata") or {}).get("dc.title") or []
              if isinstance(v, dict) and isinstance(v.get("value"), str) and v["value"].strip()]
    for wanted in (lambda v: _lang_matches(v.get("language"), lang), lambda v: not v.get("language")):
        for value in titles:
            if wanted(value):
                return value["value"].strip()
    name = site.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return titles[0]["value"].strip() if titles else None


class SiteTitle:
    def __init__(self, dspace: DSpaceClient, configured: str | None, default_language: str,
                 refresh_interval: int = 3600, retry_interval: int = 60):
        self.dspace = dspace
        self.configured = (configured or "").strip() or None
        self.default_language = default_language
        self.refresh_interval = refresh_interval
        self.retry_interval = retry_interval
        self._site: dict[str, Any] | None = None
        # Called with the new default title when it changes (updates the MCP serverInfo).
        self.on_change: Callable[[str], None] | None = None

    def get(self, lang: str | None = None) -> str:
        """The title for a page language (default: MCP_DEFAULT_LANGUAGE)."""
        if self.configured:
            return self.configured
        if self._site is not None:
            title = pick_title(self._site, lang or self.default_language)
            if title:
                return title
        return FALLBACK_TITLE

    async def refresh(self) -> bool:
        """Fetch the Site from DSpace; False (and the old title kept) if that fails."""
        before = self.get()
        try:
            data = await self.dspace.get_public("api/core/sites")
        except (DSpaceError, httpx.HTTPError, ValueError) as exc:
            logger.warning("Repository name not read from DSpace (%r); showing %r", exc, before)
            return False
        sites = (data.get("_embedded") or {}).get("sites") if isinstance(data, dict) else None
        if not sites or not isinstance(sites[0], dict):
            logger.warning("DSpace returned no Site object; showing %r", before)
            return False
        self._site = sites[0]
        after = self.get()
        if after != before:
            logger.info("Repository name: %r", after)
            if self.on_change:
                self.on_change(after)
        return True

    async def run_forever(self) -> None:
        if self.configured:
            return
        while True:
            try:
                ok = await self.refresh()
            except Exception:
                # Keep refreshing; an unexpected answer must not freeze the name for good.
                logger.exception("Reading the repository name failed")
                ok = False
            await asyncio.sleep(self.refresh_interval if ok else self.retry_interval)
