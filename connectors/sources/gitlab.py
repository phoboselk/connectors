# Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V.
# SPDX-License-Identifier: Elastic-2.0
"""
GitLab connector for the Elastic connectors framework.

Feature parity with the official GitHub connector (as documented):
- Objects synced: **Projects**, **Issues**, **Tasks, Incidents**, **Merge Requests**, **Files** (.md, .markdown, .rst)
- Full and incrementl syncs supported. 
- Advanced rules (optional): filter by project + issue/MR query + branch (see notes below).

This module is designed to live at: `connectors/sources/gitlab.py`

Tested against GitLab API v4 (gitlab.com and self‑managed). Uses async HTTP via aiohttp.

NOTE ABOUT CONFIG FIELDS
------------------------
The Elastic connectors framework expects `get_default_configuration()` to return a list of
**Rich Configurable Fields (RCF)**. Below we return them as plain dictionaries that mirror
the RCF schema commonly used in other sources. If your framework version requires concrete
classes, convert these dicts to `RichConfigurableField` objects in place (field names map 1:1).

Minimal plist of expected keys per field:
- `name` (str, unique), `label` (str), `type` ("str"|"int"|"bool"|"list"),
  `default` (Any), `required` (bool), `sensitive` (bool, optional), `tooltip` (str, optional),
  `value` is set by Kibana at runtime; the connector reads via `self.configuration`.

ADVANCED RULES (OPTIONAL)
-------------------------
If you enable `advanced_rules_enabled = True`, you may pass rules of the form (JSON array):
[
  {
    "project": "namespace/name",              # optional – restricts to a single project
    "filter": {
      "issue": "label:bug state:opened",     # GitLab issue search query (subset)
      "mr":    "label:backend state:merged", # GitLab MR search query (subset)
      "branch":"main"                        # branch name for file harvesting
    }
  }
]
This file includes internal parsers for a practical subset (label:, state:, author:, assignee:). If no
rules are provided, a default rule (*) is applied: all accessible projects; issues/MRs: all states;
files from default branch.

"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Iterable, List, Optional, Tuple

import aiohttp

try:
    # Elastic connectors framework (present when running inside the service)
    from connectors.source import BaseDataSource  # type: ignore
    from connectors.logger import logger  # type: ignore
except Exception:  # pragma: no cover - allow local linting
    # Lightweight fallbacks for local testing (provide a null logger and minimal BaseDataSource)
    class _NullLogger:
        def debug(self, *a, **k):
            pass

        def info(self, *a, **k):
            print(*a)

        def warning(self, *a, **k):
            print("WARNING:", *a)

        def error(self, *a, **k):
            print("ERROR:", *a)

        def exception(self, *a, **k):
            print("EXC:", *a)

    logger = _NullLogger()  # type: ignore

    class BaseDataSource:  # type: ignore
        name = "Base"
        service_type = "base"
        basic_rules_enabled = True
        advanced_rules_enabled = False

        def __init__(self, configuration: Optional[dict] = None, *_, **__):
            self.configuration = configuration or {}

        async def close(self):
            pass

        async def ping(self):
            raise NotImplementedError

        async def get_docs(self, *_, **__):
            raise NotImplementedError


# ----------------------------
# HTTP client for GitLab API
# ----------------------------

GITLAB_CLOUD_API = "https://gitlab.com/api/v4"


@dataclass
class RateLimits:
    remaining: Optional[int] = None
    reset_epoch: Optional[int] = None


class GitLabError(Exception):
    pass


class GitLabClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        ssl: bool = True,
        ssl_ca: Optional[str] = None,
        retry_count: int = 3,
        timeout: int = 30,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.retry_count = max(0, int(retry_count))
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self._session: Optional[aiohttp.ClientSession] = None
        self._ssl = ssl
        self._ssl_ca = ssl_ca

    async def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            headers = {"Private-Token": self.token}
            connector: Optional[aiohttp.TCPConnector] = None
            if not self._ssl:
                connector = aiohttp.TCPConnector(ssl=False)
            self._session = aiohttp.ClientSession(headers=headers, timeout=self.timeout, connector=connector)
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    @staticmethod
    def _parse_rate_limits(headers: aiohttp.typedefs.LooseHeaders) -> RateLimits:
        # GitLab rate limit headers: RateLimit-Remaining, RateLimit-Reset (seconds until reset)
        remaining = headers.get("RateLimit-Remaining")
        reset = headers.get("RateLimit-Reset")
        rl = RateLimits()
        try:
            if remaining is not None:
                rl.remaining = int(remaining)
        except Exception:
            pass
        try:
            if reset is not None:
                # Reset is seconds offset; convert to epoch seconds
                rl.reset_epoch = int(time.time()) + int(reset)
        except Exception:
            pass
        return rl

    async def _sleep_for_reset(self, rl: RateLimits) -> None:
        now = int(time.time())
        if rl.reset_epoch and rl.reset_epoch > now:
            wait = rl.reset_epoch - now + 1
            logger.warning("Rate limit reached; sleeping %s seconds until reset", wait)
            await asyncio.sleep(wait)

    async def _request(self, method: str, path: str, params: Optional[dict] = None) -> aiohttp.ClientResponse:
        url = path if path.startswith("http") else f"{self.base_url}{path}"
        # Normalize query params: aiohttp/yarl requires str|int|float values; booleans must be strings
        if params:
            norm: Dict[str, Any] = {}
            for k, v in params.items():
                if v is None:
                    continue
                if isinstance(v, bool):
                    norm[k] = "true" if v else "false"
                elif isinstance(v, (list, tuple)):
                    norm[k] = ",".join(str(x) for x in v)
                else:
                    norm[k] = v
            params = norm
        sess = await self._ensure_session()
        last_exc: Optional[BaseException] = None
        for attempt in range(self.retry_count + 1):
            try:
                resp = await sess.request(method, url, params=params)
                if resp.status == 429:
                    rl = self._parse_rate_limits(resp.headers)
                    await resp.release()
                    await self._sleep_for_reset(rl)
                    continue
                if 500 <= resp.status < 600:
                    # retry on server errors
                    await resp.release()
                    await asyncio.sleep(2 ** attempt)
                    continue
                return resp
            except Exception as e:  # network errors
                last_exc = e
                await asyncio.sleep(2 ** attempt)
        raise GitLabError(f"HTTP {method} {url} failed after retries: {last_exc}")

    async def get_json(self, path: str, params: Optional[dict] = None) -> Any:
        async with await self._request("GET", path, params=params) as resp:
            if resp.status >= 400:
                text = await resp.text()
                raise GitLabError(f"GET {path} -> {resp.status}: {text}")
            return await resp.json()

    async def get_raw(self, path: str, params: Optional[dict] = None) -> bytes:
        async with await self._request("GET", path, params=params) as resp:
            if resp.status >= 400:
                text = await resp.text()
                raise GitLabError(f"GET {path} -> {resp.status}: {text}")
            return await resp.read()

    async def paginate(self, path: str, params: Optional[dict] = None) -> AsyncIterator[Any]:
        page = 1
        params = dict(params or {})
        params.setdefault("per_page", 100)
        while True:
            params["page"] = page
            async with await self._request("GET", path, params=params) as resp:
                if resp.status >= 400:
                    text = await resp.text()
                    raise GitLabError(f"GET {path} -> {resp.status}: {text}")
                data = await resp.json()
                if not isinstance(data, list):
                    break
                for item in data:
                    yield item
                next_page = resp.headers.get("X-Next-Page")
                if not next_page:
                    break
                try:
                    page = int(next_page)
                except Exception:
                    break

    # ---------------- API helpers ----------------

    async def get_current_user(self) -> dict:
        return await self.get_json("/user")

    async def get_group(self, full_path: str) -> dict:
        # GitLab supports lookup by full path
        return await self.get_json(f"/groups/{full_path}")

    async def list_group_projects(self, group_full_path: str) -> AsyncIterator[dict]:
        async for p in self.paginate(f"/groups/{group_full_path}/projects", params={"include_subgroups": True, "with_shared": True, "simple": True}):
            yield p

    async def list_my_projects(self) -> AsyncIterator[dict]:
        async for p in self.paginate("/projects", params={"membership": True, "simple": True}):
            yield p

    async def get_project(self, project_id_or_path: str) -> dict:
        return await self.get_json(f"/projects/{project_id_or_path}")

    async def list_project_members(self, project_id: int) -> AsyncIterator[dict]:
        # includes inherited members when using /members/all
        async for m in self.paginate(f"/projects/{project_id}/members/all"):
            yield m

    async def list_issues(self, project_id: int, updated_after: Optional[str] = None, search: Optional[dict] = None) -> AsyncIterator[dict]:
        params = {"state": "all", "order_by": "updated_at", "scope": "all", "per_page": 100}
        if updated_after:
            params["updated_after"] = updated_after
        if search:
            params.update(search)
        async for it in self.paginate(f"/projects/{project_id}/issues", params=params):
            yield it

    async def list_tasks(self, project_id: int, updated_after: Optional[str] = None, search: Optional[dict] = None) -> AsyncIterator[dict]:
        # Prefer the native issue_type=task if supported; otherwise we'll post-filter by response content
        params = {"state": "all", "order_by": "updated_at", "scope": "all", "per_page": 100, "issue_type": "task"}
        if updated_after:
            params["updated_after"] = updated_after
        if search:
            params.update(search)
        async for it in self.paginate(f"/projects/{project_id}/issues", params=params):
            yield it

    async def list_incidents(self, project_id: int, updated_after: Optional[str] = None, search: Optional[dict] = None) -> AsyncIterator[dict]:
        # Prefer the native issue_type=incident if supported; otherwise we'll post-filter by response content
        params = {"state": "all", "order_by": "updated_at", "scope": "all", "per_page": 100, "issue_type": "incident"}
        if updated_after:
            params["updated_after"] = updated_after
        if search:
            params.update(search)
        async for it in self.paginate(f"/projects/{project_id}/issues", params=params):
            yield it

    async def list_merge_requests(self, project_id: int, updated_after: Optional[str] = None, search: Optional[dict] = None) -> AsyncIterator[dict]:
        params = {"state": "all", "order_by": "updated_at", "scope": "all", "per_page": 100}
        if updated_after:
            params["updated_after"] = updated_after
        if search:
            params.update(search)
        async for it in self.paginate(f"/projects/{project_id}/merge_requests", params=params):
            yield it

    async def list_issue_notes(self, project_id: int, issue_iid: int, updated_after: Optional[str] = None) -> AsyncIterator[dict]:
        params = {"per_page": 100}
        prev_dt = _parse_ts(updated_after)
        async for note in self.paginate(f"/projects/{project_id}/issues/{issue_iid}/notes", params=params):
            if prev_dt is not None:
                ts = note.get("updated_at") or note.get("created_at")
                note_dt = _parse_ts(ts)
                if note_dt is not None and note_dt <= prev_dt:
                    continue
            yield note

    async def list_mr_notes(self, project_id: int, mr_iid: int, updated_after: Optional[str] = None) -> AsyncIterator[dict]:
        params = {"per_page": 100}
        prev_dt = _parse_ts(updated_after)
        async for note in self.paginate(f"/projects/{project_id}/merge_requests/{mr_iid}/notes", params=params):
            if prev_dt is not None:
                ts = note.get("updated_at") or note.get("created_at")
                note_dt = _parse_ts(ts)
                if note_dt is not None and note_dt <= prev_dt:
                    continue
            yield note

    async def get_repository_tree(self, project_id: int, ref: str, recursive: bool = True) -> AsyncIterator[dict]:
        params = {"ref": ref, "recursive": recursive, "per_page": 100}
        async for node in self.paginate(f"/projects/{project_id}/repository/tree", params=params):
            yield node

    async def get_file_raw(self, project_id: int, file_path: str, ref: str) -> bytes:
        # raw content endpoint
        return await self.get_raw(
            f"/projects/{project_id}/repository/files/{aiohttp.helpers.quote(file_path, safe='')}/raw",
            params={"ref": ref},
        )



    async def get_file_raw(self, project_id: int, file_path: str, ref: str) -> bytes:
        # raw content endpoint
        return await self.get_raw(
            f"/projects/{project_id}/repository/files/{aiohttp.helpers.quote(file_path, safe='')}/raw",
            params={"ref": ref},
        )

    async def list_commits_since(self, project_id: int, ref: str, since: Optional[str] = None) -> AsyncIterator[dict]:
        params = {"ref_name": ref, "per_page": 100}
        if since:
            params["since"] = since
        async for c in self.paginate(f"/projects/{project_id}/repository/commits", params=params):
            yield c

    async def get_commit_diff(self, project_id: int, sha: str) -> List[dict]:
        # Returns list of diffs with keys: old_path, new_path, deleted_file, renamed_file, etc.
        return await self.get_json(f"/projects/{project_id}/repository/commits/{sha}/diff")

# -------------------------------
# Utility: rules & ACL extraction
# -------------------------------

_FILE_EXT_RX = re.compile(r"\.(md|markdown|rst)$", re.I)

def _parse_ts(ts: Optional[str]) -> Optional[datetime]:
    """Parse GitLab ISO8601 timestamp (with or without fractional seconds) to aware UTC datetime.
    Returns None if parsing fails or input is falsy.
    """
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except Exception:
        try:
            return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except Exception:
            return None

def _is_task_item(issue: dict) -> bool:
    """Detect whether an issue is a Task (GitLab Work Items type 'task').
    Prefer `issue_type == 'task'` if present; otherwise fall back to label heuristics.
    """
    itype = (issue.get("issue_type") or issue.get("type") or "").lower()
    if itype == "task":
        return True
    labels = [str(l).lower() for l in issue.get("labels", [])]
    return "task" in labels or "tasks" in labels


def _is_incident_item(issue: dict) -> bool:
    """Detect whether an issue is an Incident (GitLab Work Items type 'incident').
    Prefer `issue_type == 'incident'` if present; otherwise fall back to label heuristics.
    """
    itype = (issue.get("issue_type") or issue.get("type") or "").lower()
    if itype == "incident":
        return True
    labels = [str(l).lower() for l in issue.get("labels", [])]
    return "incident" in labels or "incidents" in labels


def _parse_issue_mr_query(q: str) -> dict:
    """Parse a tiny subset of GitLab search syntax used in rules.
    Supported: label:<l>, state:<opened|closed|merged>, author:<u>, assignee:<u>
    Returns dict of query params to pass to API.
    """
    params: Dict[str, Any] = {}
    if not q:
        return params
    for token in re.split(r"\s+", q.strip()):
        if ":" not in token:
            continue
        k, v = token.split(":", 1)
        k = k.lower()
        if k == "label":
            params.setdefault("labels", []).append(v)
        elif k == "state":
            # issues: opened/closed; MRs: opened/merged/closed
            params["state"] = v
        elif k == "author":
            params["author_username"] = v
        elif k == "assignee":
            params["assignee_username"] = v
    if "labels" in params:
        params["labels"] = ",".join(params["labels"])  # GitLab expects CSV
    return params


async def _collect_project_acl(client: GitLabClient, project: dict, identity: str = "username") -> List[str]:
    """Return list of principals for DLS. identity in {"username","email"}.
    Emits strings like `user:{principal}`.
    """
    project_id = int(project["id"]) if isinstance(project.get("id"), int) else int(project.get("id"))
    principals: List[str] = []
    async for m in client.list_project_members(project_id):
        user = m.get("user", m)  # some endpoints return the user object flattened
        val = user.get(identity)
        if not val:
            continue
        principals.append(f"user:{val}")
    return principals


# ---------------------------------
# The GitLab data source definition
# ---------------------------------

class GitLabDataSource(BaseDataSource):
    name = "GitLab"
    service_type = "gitlab"
    advanced_rules_enabled = True
    # Advertise support for incremental syncs to the framework
    incremental_sync_enabled = True

    def __init__(self, configuration: Optional[dict] = None, *args, **kwargs) -> None:
        super().__init__(configuration or {}, *args, **kwargs)
        self._client: Optional[GitLabClient] = None
        self._dls_identity = "username"  # or "email"
        self._sync_cursor: Optional[dict] = None


    # ---- framework lifecycle ----

    @classmethod
    def get_default_configuration(cls) -> dict:
        # Return a DICT of field_name -> Rich Configurable Field (RCF),
        # matching the framework's BaseDataSource.get_simple_configuration() expectations.
        # The framework typically expects keys: label, type, value (default), order, sensitive, required, tooltip, display, choices.
        return {
            "data_source": {
                "label": "Data source",
                "type": "str",
                "value": "cloud",  # cloud | server
                "choices": ["cloud", "server"],
                "required": True,
                "order": 1,
                "tooltip": "GitLab.com (cloud) or self-managed server",
            },
            "host": {
                "label": "Host (self-managed)",
                "type": "str",
                "value": "https://gitlab.example.com",
                "required": False,
                "order": 2,
                "tooltip": "Base URL to your GitLab, e.g. https://gitlab.example.com. The API path /api/v4 is appended automatically.",
            },
            "token": {
                "label": "Personal Access Token",
                "type": "str",
                "sensitive": True,
                "value": "",
                "required": True,
                "order": 3,
                "tooltip": "GitLab PAT with at least 'read_api' scope.",
            },
            "project_type": {
                "label": "Project scope",
                "type": "str",
                "value": "other",  # group | other (membership)
                "choices": ["group", "other"],
                "required": True,
                "order": 4,
                "tooltip": "Sync all projects in a group, or projects where the token has membership.",
            },
            "group": {
                "label": "Group full path",
                "type": "str",
                "value": "",
                "required": False,
                "order": 5,
                "tooltip": "Required if Project scope = group. Example: my-org/my-team",
            },
            "projects": {
            "label": "Projects to include",
            "type": "str",
            "value": "*",
            "required": True,
            "order": 6,
            "tooltip": "CSV or '*' for all. Items can be 'namespace/name' or project IDs.",
        },
            "ssl_enabled": {
                "label": "Verify SSL",
                "type": "bool",
                "value": True,
                "required": True,
                "order": 7,
            },
            "ssl_ca": {
                "label": "Custom CA (PEM)",
                "type": "str",
                "value": "",
                "required": False,
                "order": 8,
            },
            "retry_count": {
                "label": "Retry count",
                "type": "int",
                "value": 3,
                "required": True,
                "order": 9,
            },
            "use_document_level_security": {
                "label": "Enable DLS",
                "type": "bool",
                "value": False,
                "required": True,
                "order": 10,
                "tooltip": "When enabled, documents include _allow_access_control from project members.",
            },
            "use_text_extraction_service": {
                "label": "Use text extraction service",
                "type": "bool",
                "value": True,
                "required": True,
                "order": 11
            },
            "comments_incremental_deep_scan": {
                "label": "Deep-scan comments during incremental",
                "type": "bool",
                "value": True,
                "required": True,
                "order": 12,
                "tooltip": "Scan comments even if the parent issue/MR did not update."
            },
            "comments_scan_limit": {
                "label": "Max parent items to scan for comments",
                "type": "int",
                "value": 2000,
                "required": True,
                "order": 13,
                "tooltip": "Safety cap per project for scanning parents for comment updates."
            }
        }

    async def _ensure_client(self) -> GitLabClient:
        if self._client is None:
            cfg = self.configuration or {}
            data_source = (cfg.get("data_source") or "cloud").lower()
            if data_source == "cloud":
                base_url = GITLAB_CLOUD_API
            else:
                host = cfg.get("host") or ""
                if not host:
                    raise GitLabError("'host' must be set when data_source = server")
                base_url = host.rstrip("/") + "/api/v4"
            token = cfg.get("token")
            if not token:
                raise GitLabError("GitLab personal access token is required")
            ssl_enabled = bool(cfg.get("ssl_enabled", True))
            ssl_ca = cfg.get("ssl_ca") or None
            retry_count = int(cfg.get("retry_count", 3))
            self._client = GitLabClient(base_url=base_url, token=token, ssl=ssl_enabled, ssl_ca=ssl_ca, retry_count=retry_count)
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.close()
        await super().close()

    # ---- basic checks ----

    async def ping(self) -> None:
        client = await self._ensure_client()
        me = await client.get_current_user()
        logger.info("Authenticated to GitLab as %s", me.get("username", me.get("name", "<unknown>")))

    # ---- sync helpers ----

    async def _iter_projects(self, client: GitLabClient) -> AsyncIterator[dict]:
        cfg = self.configuration or {}
        scope = (cfg.get("project_type") or "other").lower()
        selected: List[str] = cfg.get("projects") or ["*"]
        selected = [s.strip() for s in (selected if isinstance(selected, list) else str(selected).split(",")) if s.strip()]
        all_projects: List[dict] = []

        if scope == "group":
            group = cfg.get("group")
            if not group:
                raise GitLabError("'group' must be set when project_type = group")
            async for p in client.list_group_projects(group):
                all_projects.append(p)
        else:
            async for p in client.list_my_projects():
                all_projects.append(p)

        if selected == ["*"]:
            for p in all_projects:
                yield p
        else:
            # match by id or by path_with_namespace
            selected_set = set(selected)
            for p in all_projects:
                pid = str(p.get("id"))
                full = p.get("path_with_namespace") or p.get("name_with_namespace")
                if pid in selected_set or (full and full in selected_set):
                    yield p

    # ---- document emitters ----

    async def _emit_project_doc(self, project: dict, principals: Optional[List[str]]) -> dict:
        ts = (
            project.get("last_activity_at")
            or project.get("updated_at")
            or project.get("created_at")
            or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        doc = {
            "type": "project",
            "_id": f"project-{project['id']}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "title": project.get("name_with_namespace") or project.get("name"),
            "description": project.get("description"),
            "visibility": project.get("visibility"),
            "default_branch": project.get("default_branch"),
            "url": project.get("web_url"),
            "created_at": project.get("created_at"),
            "updated_at": project.get("last_activity_at") or project.get("updated_at"),
            "_timestamp": ts,
        }
        if principals:
            doc["_allow_access_control"] = principals
        return doc

    async def _emit_issue_doc(self, project: dict, issue: dict, principals: Optional[List[str]]) -> dict:
        ts = issue.get("updated_at") or issue.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = {
            "type": "issue",
            "_id": f"issue-{issue['id']}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "iid": issue.get("iid"),
            "title": issue.get("title"),
            "body": issue.get("description"),
            "state": issue.get("state"),
            "labels": issue.get("labels"),
            "issue_type": issue.get("issue_type") or issue.get("type"),
            "author": (issue.get("author") or {}).get("username"),
            "assignees": [a.get("username") for a in issue.get("assignees", []) if a.get("username")],
            "url": issue.get("web_url"),
            "created_at": issue.get("created_at"),
            "updated_at": issue.get("updated_at"),
            "_timestamp": ts,
        }
        if principals:
            doc["_allow_access_control"] = principals
        return doc

    async def _emit_task_doc(self, project: dict, issue: dict, principals: Optional[List[str]]) -> dict:
        ts = issue.get("updated_at") or issue.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = {
            "type": "task",
            "_id": f"task-{issue['id']}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "iid": issue.get("iid"),
            "title": issue.get("title"),
            "body": issue.get("description"),
            "state": issue.get("state"),
            "labels": issue.get("labels"),
            "issue_type": issue.get("issue_type") or issue.get("type"),
            "author": (issue.get("author") or {}).get("username"),
            "assignees": [a.get("username") for a in issue.get("assignees", []) if a.get("username")],
            "url": issue.get("web_url"),
            "created_at": issue.get("created_at"),
            "updated_at": issue.get("updated_at"),
            "_timestamp": ts,
        }
        if principals:
            doc["_allow_access_control"] = principals
        return doc

    async def _emit_issue_comment_doc(self, project: dict, issue: dict, note: dict, principals: Optional[List[str]]) -> dict:
        ts = note.get("updated_at") or note.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Determine parent type/id (issue | task | incident)
        if _is_task_item(issue):
            parent_type = "task"
            parent_id = f"task-{issue['id']}"
        elif _is_incident_item(issue):
            parent_type = "incident"
            parent_id = f"incident-{issue['id']}"
        else:
            parent_type = "issue"
            parent_id = f"issue-{issue['id']}"
        doc = {
            "type": "comment",
            "_id": f"comment-{parent_type}-{project['id']}-{issue.get('iid')}-{note['id']}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "target": parent_type,
            "parent_id": parent_id,
            "issue_iid": issue.get("iid"),
            "parent_iid": issue.get("iid"),
            "body": note.get("body"),
            "author": (note.get("author") or {}).get("username"),
            "system": note.get("system"),
            "url": f"{project.get('web_url')}/-/issues/{issue.get('iid')}#note_{note.get('id')}",
            "created_at": note.get("created_at"),
            "updated_at": note.get("updated_at"),
            "_timestamp": ts,
        }
        if principals:
            doc["_allow_access_control"] = principals
        return doc

    async def _emit_incident_doc(self, project: dict, issue: dict, principals: Optional[List[str]]) -> dict:
        ts = issue.get("updated_at") or issue.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = {
            "type": "incident",
            "_id": f"incident-{issue['id']}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "iid": issue.get("iid"),
            "title": issue.get("title"),
            "body": issue.get("description"),
            "state": issue.get("state"),
            "labels": issue.get("labels"),
            "issue_type": issue.get("issue_type") or issue.get("type"),
            "author": (issue.get("author") or {}).get("username"),
            "assignees": [a.get("username") for a in issue.get("assignees", []) if a.get("username")],
            "url": issue.get("web_url"),
            "created_at": issue.get("created_at"),
            "updated_at": issue.get("updated_at"),
            "_timestamp": ts,
        }
        if principals:
            doc["_allow_access_control"] = principals
        return doc

    async def _emit_mr_comment_doc(self, project: dict, mr: dict, note: dict, principals: Optional[List[str]]) -> dict:
        ts = note.get("updated_at") or note.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        parent_type = "mr"
        parent_id = f"mr-{mr['id']}"
        doc = {
            "type": "comment",
            "_id": f"comment-mr-{project['id']}-{mr.get('iid')}-{note['id']}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "target": parent_type,
            "parent_id": parent_id,
            "mr_iid": mr.get("iid"),
            "parent_iid": mr.get("iid"),
            "body": note.get("body"),
            "author": (note.get("author") or {}).get("username"),
            "system": note.get("system"),
            "url": f"{project.get('web_url')}/-/merge_requests/{mr.get('iid')}#note_{note.get('id')}",
            "created_at": note.get("created_at"),
            "updated_at": note.get("updated_at"),
            "_timestamp": ts,
        }
        if principals:
            doc["_allow_access_control"] = principals
        return doc

    async def _emit_mr_doc(self, project: dict, mr: dict, principals: Optional[List[str]]) -> dict:
        ts = mr.get("updated_at") or mr.get("created_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = {
            "type": "merge_request",
            "_id": f"mr-{mr['id']}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "iid": mr.get("iid"),
            "title": mr.get("title"),
            "body": mr.get("description"),
            "state": mr.get("state"),
            "labels": mr.get("labels"),
            "author": (mr.get("author") or {}).get("username"),
            "assignees": [a.get("username") for a in mr.get("assignees", []) if a.get("username")],
            "url": mr.get("web_url"),
            "created_at": mr.get("created_at"),
            "updated_at": mr.get("updated_at"),
            "merged_at": mr.get("merged_at"),
            "_timestamp": ts,
        }
        if principals:
            doc["_allow_access_control"] = principals
        return doc

    async def _emit_file_doc(
        self,
        project: dict,
        node: dict,
        ref: str,
        principals: Optional[List[str]],
        client: GitLabClient,
    ) -> Tuple[dict, Optional[Callable[[], Awaitable[dict]]]]:
        path = node.get("path") or node.get("name")
        url = f"{project.get('web_url')}/-/blob/{ref}/{path}"
        ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = {
            "type": "file",
            "_id": f"file-{project['id']}-{path}",
            "project_id": project["id"],
            "project_path": project.get("path_with_namespace"),
            "path": path,
            "name": node.get("name") or path.split("/")[-1],
            "url": url,
            "branch": ref,
            "_timestamp": ts_now,
        }
        if principals:
            doc["_allow_access_control"] = principals

        async def _lazy(*, doit: bool = False, timestamp: Optional[str] = None, **_kwargs) -> dict:
            # Framework passes doit/timestamp; if not doit, no fetch
            if not doit:
                return {}
            content = await client.get_raw(
                f"/projects/{project['id']}/repository/files/{aiohttp.helpers.quote(path, safe='')}/raw",
                params={"ref": ref},
            )
            return {
                "_attachment": base64.b64encode(content).decode("ascii"),
                "_timestamp": timestamp,
            }

        return doc, _lazy

    # ---- main entry points ----
    def sync_cursor(self):
        return self._sync_cursor

    async def get_docs(self, filtering: Optional[dict] = None) -> AsyncIterator[Tuple[dict, Optional[Callable[[], Awaitable[dict]]]]]:
        """Yield (document, lazy_download) tuples.
        - filtering: may contain advanced rules under filtering["advanced_snippet"]["value"]
        """
        client = await self._ensure_client()
        cfg = self.configuration or {}
        dls = bool(cfg.get("use_document_level_security", False))

        # Parse advanced rules (if any)
        rules: List[dict] = []
        adv = None
        if filtering:
            adv = (((filtering or {}).get("advanced_snippet") or {}).get("value"))
        if isinstance(adv, list) and adv:
            rules = adv
        else:
            rules = [{"project": None, "filter": {}}]

        for project in [p async for p in self._iter_projects(client)]:
            for rule in rules:
                proj_rule = rule.get("project")
                if proj_rule and proj_rule not in {str(project.get("id")), project.get("path_with_namespace"), project.get("name_with_namespace")}:
                    continue

                principals: Optional[List[str]] = None
                if dls:
                    principals = await _collect_project_acl(client, project, identity=self._dls_identity)

                # 1) Project doc
                yield await self._emit_project_doc(project, principals), None

                # Build search filters for Issues and MRs
                flt = (rule.get("filter") or {}) if isinstance(rule, dict) else {}
                issue_q = _parse_issue_mr_query(str(flt.get("issue", "")))
                mr_q = _parse_issue_mr_query(str(flt.get("mr", flt.get("pr", ""))))  # treat pr alias as mr

                # 2) Issues
                async for issue in client.list_issues(project_id=int(project["id"]), search=issue_q):
                    # Skip tasks/incidents here; they are handled separately below
                    if _is_task_item(issue) or _is_incident_item(issue):
                        continue
                    yield await self._emit_issue_doc(project, issue, principals), None
                    # Issue comments
                    async for note in client.list_issue_notes(int(project["id"]), int(issue.get("iid"))):
                        comment = await self._emit_issue_comment_doc(project, issue, note, principals)
                        yield comment, None

                # 2b) Tasks (GitLab Work Item subtype)
                task_q = _parse_issue_mr_query(str(flt.get("task", "")))
                task_q.setdefault("issue_type", "task")
                async for task in client.list_tasks(project_id=int(project["id"]), search=task_q):
                    if not _is_task_item(task):
                        continue
                    yield await self._emit_task_doc(project, task, principals), None
                    # Task comments
                    async for note in client.list_issue_notes(int(project["id"]), int(task.get("iid"))):
                        comment = await self._emit_issue_comment_doc(project, task, note, principals)
                        yield comment, None

                # 2c) Incidents (GitLab Work Item subtype)
                incident_q = _parse_issue_mr_query(str(flt.get("incident", "")))
                incident_q.setdefault("issue_type", "incident")
                async for inc in client.list_incidents(project_id=int(project["id"]), search=incident_q):
                    if not _is_incident_item(inc):
                        continue
                    yield await self._emit_incident_doc(project, inc, principals), None
                    # Incident comments
                    async for note in client.list_issue_notes(int(project["id"]), int(inc.get("iid"))):
                        comment = await self._emit_issue_comment_doc(project, inc, note, principals)
                        yield comment, None

                # 3) Merge Requests
                async for mr in client.list_merge_requests(project_id=int(project["id"]), search=mr_q):
                    yield await self._emit_mr_doc(project, mr, principals), None
                    # MR comments
                    async for note in client.list_mr_notes(int(project["id"]), int(mr.get("iid"))):
                        comment = await self._emit_mr_comment_doc(project, mr, note, principals)
                        yield comment, None

                # 4) Files (.md/.markdown/.rst) from branch
                branch = str(flt.get("branch") or project.get("default_branch") or "main")
                async for node in client.get_repository_tree(int(project["id"]), ref=branch, recursive=True):
                    if node.get("type") != "blob":
                        continue
                    path = node.get("path") or node.get("name") or ""
                    if not _FILE_EXT_RX.search(path):
                        continue
                    yield await self._emit_file_doc(project, node, branch, principals, client)


    async def get_docs_incrementally(self, sync_cursor, filtering: Optional[dict] = None) -> AsyncIterator[Tuple[dict, Optional[Callable[[], Awaitable[dict]]], str]]:
        """Yield documents changed since the last incremental sync using a timestamp cursor.
        The sync_cursor is a connector-defined dictionary. We use {"ts": ISO8601}.
        Returns tuples of (doc, lazy_download, op) where op is "index" or "delete".
        """
        client = await self._ensure_client()
        cfg = self.configuration or {}
        dls = bool(cfg.get("use_document_level_security", False))

        prev_ts: Optional[str] = None
        if isinstance(sync_cursor, dict):
            prev_ts = sync_cursor.get("ts")

        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Pre-set the new cursor. The service will persist it at the end.
        self._sync_cursor = {"ts": now_ts}

        # If there's no previous cursor, perform a no-op incremental and just advance the cursor
        if not prev_ts:
            logger.info("[GitLab] Incremental called without a previous cursor; advancing cursor to %s and exiting.", now_ts)
            return

        # Parse advanced rules (if any)
        rules: List[dict] = []
        adv = None
        if filtering:
            adv = (((filtering or {}).get("advanced_snippet") or {}).get("value"))
        if isinstance(adv, list) and adv:
            rules = adv
        else:
            rules = [{"project": None, "filter": {}}]

        for project in [p async for p in self._iter_projects(client)]:
            for rule in rules:
                proj_rule = rule.get("project")
                if proj_rule and proj_rule not in {str(project.get("id")), project.get("path_with_namespace"), project.get("name_with_namespace")}:
                    continue

                principals: Optional[List[str]] = None
                if dls:
                    principals = await _collect_project_acl(client, project, identity=self._dls_identity)

                flt = (rule.get("filter") or {}) if isinstance(rule, dict) else {}
                issue_q = _parse_issue_mr_query(str(flt.get("issue", "")))
                mr_q = _parse_issue_mr_query(str(flt.get("mr", flt.get("pr", ""))))
                branch = str(flt.get("branch") or project.get("default_branch") or "main")

                # Issues updated since prev_ts
                async for issue in client.list_issues(project_id=int(project["id"]), updated_after=prev_ts, search=issue_q):
                    if _is_task_item(issue) or _is_incident_item(issue):
                        continue
                    doc = await self._emit_issue_doc(project, issue, principals)
                    yield doc, None, "index"
                    # Issue comments updated since prev_ts
                    async for note in client.list_issue_notes(int(project["id"]), int(issue.get("iid")), updated_after=prev_ts):
                        cdoc = await self._emit_issue_comment_doc(project, issue, note, principals)
                        yield cdoc, None, "index"

                # Tasks updated since prev_ts
                task_q = _parse_issue_mr_query(str(flt.get("task", "")))
                task_q.setdefault("issue_type", "task")
                async for task in client.list_tasks(project_id=int(project["id"]), updated_after=prev_ts, search=task_q):
                    if not _is_task_item(task):
                        continue
                    doc = await self._emit_task_doc(project, task, principals)
                    yield doc, None, "index"
                    # Task comments updated since prev_ts
                    async for note in client.list_issue_notes(int(project["id"]), int(task.get("iid")), updated_after=prev_ts):
                        cdoc = await self._emit_issue_comment_doc(project, task, note, principals)
                        yield cdoc, None, "index"

                # Incidents updated since prev_ts
                incident_q = _parse_issue_mr_query(str(flt.get("incident", "")))
                incident_q.setdefault("issue_type", "incident")
                async for inc in client.list_incidents(project_id=int(project["id"]), updated_after=prev_ts, search=incident_q):
                    if not _is_incident_item(inc):
                        continue
                    doc = await self._emit_incident_doc(project, inc, principals)
                    yield doc, None, "index"
                    # Incident comments updated since prev_ts
                    async for note in client.list_issue_notes(int(project["id"]), int(inc.get("iid")), updated_after=prev_ts):
                        cdoc = await self._emit_issue_comment_doc(project, inc, note, principals)
                        yield cdoc, None, "index"

                # Merge Requests updated since prev_ts
                async for mr in client.list_merge_requests(project_id=int(project["id"]), updated_after=prev_ts, search=mr_q):
                    doc = await self._emit_mr_doc(project, mr, principals)
                    yield doc, None, "index"
                    # MR comments updated since prev_ts
                    async for note in client.list_mr_notes(int(project["id"]), int(mr.get("iid")), updated_after=prev_ts):
                        cdoc = await self._emit_mr_comment_doc(project, mr, note, principals)
                        yield cdoc, None, "index"

                # Files changed since prev_ts (from commit history)
                changed: Dict[str, str] = {}
                async for commit in client.list_commits_since(int(project["id"]), ref=branch, since=prev_ts):
                    sha = commit.get("id") or commit.get("sha")
                    if not sha:
                        continue
                    try:
                        diffs = await client.get_commit_diff(int(project["id"]), sha)
                    except Exception as e:  # be resilient to large diffs or permission quirks
                        logger.warning("Could not fetch diff for commit %s in %s: %s", sha, project.get("path_with_namespace"), e)
                        continue
                    for d in diffs or []:
                        deleted = bool(d.get("deleted_file"))
                        renamed = bool(d.get("renamed_file"))
                        new_path = d.get("new_path")
                        old_path = d.get("old_path")
                        # mark deletions and renames (delete old, index new)
                        if deleted:
                            if old_path and _FILE_EXT_RX.search(old_path):
                                changed[old_path] = "delete"
                            continue
                        if renamed and old_path and _FILE_EXT_RX.search(old_path):
                            changed[old_path] = "delete"
                        path = new_path or old_path
                        if path and _FILE_EXT_RX.search(path):
                            changed[path] = "index"

                for path, action in changed.items():
                    if action == "delete":
                        doc_id = f"file-{project['id']}-{path}"
                        yield {"_id": doc_id}, None, "delete"
                    else:
                        node = {"path": path, "name": path.split("/")[-1], "type": "blob"}
                        doc, lazy = await self._emit_file_doc(project, node, branch, principals, client)
                        yield doc, lazy, "index"

                # --- Comment-only deep scan (optional) ---
                deep_scan = bool((self.configuration or {}).get("comments_incremental_deep_scan", True))
                scan_limit = int((self.configuration or {}).get("comments_scan_limit", 2000))
                if deep_scan:
                    # Issues/Tasks/Incidents: scan up to scan_limit parents for notes updated since prev_ts
                    count = 0
                    async for issue in client.list_issues(project_id=int(project["id"])):
                        if count >= scan_limit:
                            break
                        # Skip if iid missing
                        iid = issue.get("iid")
                        if not iid:
                            continue
                        count += 1
                        async for note in client.list_issue_notes(int(project["id"]), int(iid), updated_after=prev_ts):
                            cdoc = await self._emit_issue_comment_doc(project, issue, note, principals)
                            yield cdoc, None, "index"

                    # Merge Requests: scan up to scan_limit parents for notes updated since prev_ts
                    count = 0
                    async for mr in client.list_merge_requests(project_id=int(project["id"])):
                        if count >= scan_limit:
                            break
                        mid = mr.get("iid")
                        if not mid:
                            continue
                        count += 1
                        async for note in client.list_mr_notes(int(project["id"]), int(mid), updated_after=prev_ts):
                            cdoc = await self._emit_mr_comment_doc(project, mr, note, principals)
                            yield cdoc, None, "index"

# Optional alias expected by some versions of the framework
DataSource = GitLabDataSource