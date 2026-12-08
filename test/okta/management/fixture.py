"""Local-only, stateful Okta management contract fixture.

This is deliberately a small provider model, not an Okta emulator.  It exposes
only the management operations used by the offline contract tests and keeps an
independent journal so callers can verify what the provider observed.
"""
from __future__ import annotations

import base64
import json
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


class FixtureError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass
class Faults:
    deny_reader: bool = False
    deny_users: bool = False
    mismatch_user: bool = False
    malformed_user: bool = False
    deny_writer: bool = False
    rate_limit_reads: int = 0
    rate_limit_writes: int = 0
    partial_page: int | None = None
    single_row_pages: bool = False
    lose_next_write_response: bool = False
    hold_next_grant: bool = False
    hold_next_revoke: bool = False


@dataclass
class JournalEntry:
    operation: str
    method: str
    path: str
    status: int
    detail: dict[str, Any] = field(default_factory=dict)


class ManagementFixture:
    """Resettable synthetic org with scoped reader/writer service assertions."""

    ORG = "00o-offline-synthetic"
    APP = "0oa-workforce"
    READER_SCOPE = frozenset({"okta.users.read", "okta.groups.read", "okta.apps.read"})
    WRITER_SCOPE = frozenset({"okta.users.read", "okta.groups.read", "okta.apps.read", "okta.apps.manage", "okta.groups.manage"})

    def __init__(self, keys, *, now=None, origin="https://127.0.0.1:9443"):
        if set(keys) != {"reader", "writer"}:
            raise ValueError("reader and writer public keys required")
        reader_keys = keys["reader"] if isinstance(keys["reader"], (list, tuple)) else [keys["reader"]]
        if not reader_keys or keys["writer"] in reader_keys:
            raise ValueError("distinct reader and writer public keys required")
        self._keys = {"reader": list(reader_keys), "writer": keys["writer"]}
        self._lock = threading.RLock()
        self._held_user: str | None = None
        self.status_captured = threading.Event()
        self._status_release = threading.Event()
        self.grant_arrived = threading.Event()
        self.grant_release = threading.Event()
        self.revoke_arrived = threading.Event()
        self.revoke_release = threading.Event()
        self._clock = time.time if now is None else lambda: now
        self._offset = 0
        self.origin = origin.rstrip("/")
        self.token_audience = self.origin + "/oauth2/v1/token"
        self.reset()

    def _verify(self, client, kid, message, signature):
        keys = self._keys[client] if client == "reader" else [self._keys[client]]
        if client == "reader":
            index = {"reader": 0, "reader-new": 1}.get(kid)
            keys = [keys[index]] if index is not None and index < len(keys) else []
        with tempfile.NamedTemporaryFile() as sig:
            sig.write(signature)
            sig.flush()
            return any(subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", key, "-signature", sig.name],
                input=message, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0 for key in keys)

    @property
    def now(self) -> int:
        return int(self._clock()) + self._offset

    def advance(self, seconds: int) -> None:
        with self._lock:
            self._offset += seconds

    def reset(self) -> None:
        with self._lock:
            self._offset = 0
            self.management_requests = 0
            self.grant_arrived.clear()
            self.grant_release.set()
            self.revoke_arrived.clear()
            self.revoke_release.set()
            self._held_user = None
            self.status_changed_ns = {}
            self.status_read_ns = {}
            self.status_captured.clear()
            self._status_release.set()
            self.users = {
                "00u-alice": {"id": "00u-alice", "profile": {"login": "alice@example.test"}, "status": "ACTIVE"},
                "00u-bob": {"id": "00u-bob", "profile": {"login": "bob@example.test"}, "status": "ACTIVE"},
                "00u-carol": {"id": "00u-carol", "profile": {"login": "carol@example.test"}, "status": "ACTIVE"},
            }
            self.groups = {"00g-engineering": {"id": "00g-engineering", "profile": {"name": "Engineering"}},
                           "00g-contractors": {"id": "00g-contractors", "profile": {"name": "Contractors"}}}
            self.apps = {self.APP: {"id": self.APP, "label": "Pathwarden Workforce"}, "0oa-other": {"id": "0oa-other", "label": "Unrelated"}}
            self.group_members: set[tuple[str, str]] = {("00g-engineering", "00u-alice")}
            self.app_group_edges: set[tuple[str, str]] = {(self.APP, "00g-engineering")}
            self.app_direct_edges: set[tuple[str, str]] = {(self.APP, "00u-bob")}
            self.faults = Faults()
            self.journal: list[JournalEntry] = []
            self._tokens: dict[str, tuple[frozenset[str], int]] = {}
            self._seen_assertions: set[tuple[str, str]] = set()

    def token(self, assertion, requested_scopes):
        try:
            h, p, sig = assertion.split(".")
            header = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
            payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
            client = payload["sub"]
            valid = (header.get("alg") == "RS256" and client == payload["iss"]
                     and client in self._keys and payload["aud"] == self.token_audience
                     and self.now - 3600 < payload["iat"] <= self.now + 5
                     and self.now < payload["exp"] <= payload["iat"] + 3600
                     and self._verify(client, header.get("kid"), (h + "." + p).encode(),
                                      base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))))
            jti = payload["jti"]
            valid = valid and isinstance(jti, str) and bool(jti)
        except (KeyError, ValueError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise FixtureError(401, "invalid_client", "invalid client assertion")
        scopes = frozenset(requested_scopes.split())
        if not scopes or not scopes <= (self.WRITER_SCOPE if client == "writer" else self.READER_SCOPE):
            raise FixtureError(403, "invalid_scope", "requested scope not registered")
        with self._lock:
            if (client, jti) in self._seen_assertions:
                raise FixtureError(401, "invalid_client", "assertion replay")
            self._seen_assertions.add((client, jti))
            raw = uuid.uuid4().hex
            self._tokens[raw] = scopes, self.now + 300
            return raw

    def _auth(self, token: str, required: str, write: bool = False) -> None:
        scopes, exp = self._tokens.get(token, (frozenset(), 0))
        if exp <= self.now:
            raise FixtureError(401, "invalid_token", "expired or unknown token")
        if required not in scopes:
            raise FixtureError(403, "insufficient_scope", "required scope missing")
        if write and self.faults.rate_limit_writes:
            self.faults.rate_limit_writes -= 1
            raise FixtureError(429, "E0000047", "rate limit")
        if write and self.faults.deny_writer:
            raise FixtureError(403, "insufficient_scope", "writer scope required")
        if not write and self.faults.deny_reader:
            raise FixtureError(403, "insufficient_scope", "reader temporarily denied")

    def _record(self, operation: str, method: str, path: str, status: int, **detail: Any) -> None:
        self.journal.append(JournalEntry(operation, method, path, status, detail))

    def app_users(self, token: str, app_id: str, *, after: int = 0, limit: int = 2) -> tuple[list[dict[str, Any]], str | None]:
        self._auth(token, "okta.apps.read")
        with self._lock:
            if self.faults.rate_limit_reads:
                self.faults.rate_limit_reads -= 1
                self._record("read", "GET", f"/apps/{app_id}/users", 429)
                raise FixtureError(429, "E0000047", "rate limit")
            if app_id not in self.apps:
                raise FixtureError(404, "E0000007", "application not found")
            if after < 0 or not 1 <= limit <= 200:
                raise FixtureError(400, "invalid_request", "invalid page")
            if self.faults.single_row_pages:
                limit = 1
            rows = self.effective_app_users(token, app_id)
            if self.faults.partial_page is not None and after >= self.faults.partial_page:
                self._record("read", "GET", f"/apps/{app_id}/users", 503)
                raise FixtureError(503, "partial_page", "page interrupted")
            page, nxt = rows[after:after + limit], (after + limit if after + limit < len(rows) else None)
            self._record("read", "GET", f"/apps/{app_id}/users", 200, count=len(page), after=after)
            return page, (str(nxt) if nxt is not None else None)

    def effective_app_users(self, token: str, app_id: str) -> list[dict[str, Any]]:
        self._auth(token, "okta.apps.read")
        direct = {u for a, u in self.app_direct_edges if a == app_id}
        inherited = {u for a, g in self.app_group_edges if a == app_id for gg, u in self.group_members if gg == g} - direct
        return [{"id": u, "scope": "USER", "source": "direct"} for u in sorted(direct)] + [{"id": u, "scope": "GROUP", "source": "inherited"} for u in sorted(inherited)]

    def assign_app_user(self, token: str, app_id: str, user_id: str) -> None:
        self._auth(token, "okta.apps.manage", True)
        if user_id not in self.users or app_id not in self.apps: raise FixtureError(404, "E0000007", "resource not found")
        if self.faults.hold_next_grant:
            self.faults.hold_next_grant = False
            self.grant_release.clear()
            self.grant_arrived.set()
            if not self.grant_release.wait(timeout=15):
                raise FixtureError(503, "gate_timeout", "grant gate not released")
        self.app_direct_edges.add((app_id, user_id)); self._record("write", "POST", f"/apps/{app_id}/users", 200, user_id=user_id)
        if self.faults.lose_next_write_response: self.faults.lose_next_write_response = False; raise FixtureError(599, "unknown", "response lost after commit")
    def remove_app_user(self, token: str, app_id: str, user_id: str) -> None:
        self._auth(token, "okta.apps.manage", True)
        if app_id not in self.apps or user_id not in self.users:
            raise FixtureError(404, "E0000007", "resource not found")
        if self.faults.hold_next_revoke:
            self.faults.hold_next_revoke = False
            self.revoke_release.clear()
            self.revoke_arrived.set()
            if not self.revoke_release.wait(timeout=15):
                raise FixtureError(503, "revoke_gate_timeout", "revoke gate not released")
        if (app_id, user_id) in self.app_direct_edges:
            self.app_direct_edges.remove((app_id, user_id))
        self._record("write", "DELETE", f"/apps/{app_id}/users/{user_id}", 204, user_id=user_id)
    def group_membership(self, token: str, group_id: str) -> list[str]:
        self._auth(token, "okta.groups.read")
        if group_id not in self.groups: raise FixtureError(404, "E0000007", "group not found")
        out = sorted(u for g, u in self.group_members if g == group_id); self._record("read", "GET", f"/groups/{group_id}/users", 200, count=len(out)); return out

    def add_group_member(self, token: str, group_id: str, user_id: str) -> None:
        self._auth(token, "okta.groups.manage", True)
        if group_id not in self.groups or user_id not in self.users: raise FixtureError(404, "E0000007", "resource not found")
        self.group_members.add((group_id, user_id)); self._record("write", "PUT", f"/groups/{group_id}/users/{user_id}", 204, user_id=user_id)

    def remove_group_member(self, token: str, group_id: str, user_id: str) -> None:
        self._auth(token, "okta.groups.manage", True)
        if group_id not in self.groups or user_id not in self.users: raise FixtureError(404, "E0000007", "resource not found")
        self.group_members.discard((group_id, user_id)); self._record("write", "DELETE", f"/groups/{group_id}/users/{user_id}", 204, user_id=user_id)

    def hold_status(self, user_id: str | None) -> None:
        with self._lock:
            self._held_user = user_id
            self.status_captured.clear()
            if user_id is None:
                self._status_release.set()
            else:
                self._status_release.clear()

    def read_journal(self) -> list[JournalEntry]:
        with self._lock: return list(self.journal)

    def set_user(self, user_id: str, *, login: str | None = None, status: str | None = None) -> None:
        """Change provider-side observations without changing the immutable user ID."""
        with self._lock:
            user = self.users[user_id]
            if login is not None:
                user["profile"]["login"] = login
            if status is not None:
                user["status"] = status
                self.status_changed_ns[user_id] = time.monotonic_ns()
            self._record("control", "POST", "/users", 200, user_id=user_id,
                         login=user["profile"]["login"], user_status=user["status"])

    def user_snapshot(self, user_id):
        with self._lock:
            row = dict(self.users[user_id])
            self.status_read_ns[user_id] = time.monotonic_ns()
            hold = self._held_user == user_id
            if hold:
                self._held_user = None  # only this response is delayed
                self.status_captured.set()
        if hold and not self._status_release.wait(timeout=15):
            raise FixtureError(503, "gate_timeout", "status gate not released")
        return row


