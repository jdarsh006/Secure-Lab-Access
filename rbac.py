"""Role-based access control. Default deny.

Two read-only tables decide everything:
  ROLE_PERMISSIONS     role      -> permissions it holds
  OP_REQUIREMENTS      wire op   -> permission it needs (or SESSION_ONLY)

A request is allowed only if its op is listed, the role is known, and the
role holds the required permission. Anything not listed (a new op someone
forgot to map, an unknown role string from the database, a typo) is denied.

The server calls authorize() with the role from SessionManager.validate().
That role is re-read from the database on every request, so a role change or
account disablement takes effect on the next request.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Final, Mapping

from protocol import Op
from storage import Role


class Permission(str, Enum):
    READ_RESOURCE = "READ_RESOURCE"
    UPLOAD_RESOURCE = "UPLOAD_RESOURCE"
    DELETE_RESOURCE = "DELETE_RESOURCE"
    VIEW_AUDIT_LOGS = "VIEW_AUDIT_LOGS"
    MANAGE_USERS = "MANAGE_USERS"


class _SessionOnly:
    """Marker: the op needs a valid session but no specific permission."""
    def __repr__(self) -> str:
        return "SESSION_ONLY"


SESSION_ONLY: Final = _SessionOnly()

P = Permission
ROLE_PERMISSIONS: Mapping[Role, frozenset[Permission]] = MappingProxyType({
    Role.RESEARCHER:  frozenset({P.READ_RESOURCE, P.UPLOAD_RESOURCE}),
    Role.LAB_MANAGER: frozenset({P.READ_RESOURCE, P.UPLOAD_RESOURCE, P.DELETE_RESOURCE, P.VIEW_AUDIT_LOGS}),
    Role.ADMIN:       frozenset(Permission),
})

OP_REQUIREMENTS: Mapping[Op, Permission | _SessionOnly] = MappingProxyType({
    Op.PING:            SESSION_ONLY,
    Op.WHOAMI:          SESSION_ONLY,
    Op.LOGOUT:          SESSION_ONLY,
    Op.SEND_MESSAGE:    SESSION_ONLY,
    Op.LIST_RESOURCES:  P.READ_RESOURCE,
    Op.READ_RESOURCE:   P.READ_RESOURCE,
    Op.UPLOAD_BEGIN:    P.UPLOAD_RESOURCE,
    Op.UPLOAD_CHUNK:    P.UPLOAD_RESOURCE,
    Op.UPLOAD_COMMIT:   P.UPLOAD_RESOURCE,
    Op.UPLOAD_ABORT:    P.UPLOAD_RESOURCE,
    Op.DELETE_RESOURCE: P.DELETE_RESOURCE,
    Op.VIEW_AUDIT_LOGS: P.VIEW_AUDIT_LOGS,
    Op.MANAGE_USERS:    P.MANAGE_USERS,
})


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    permission: Permission | None   # None for session-only ops or when the op is unmapped
    reason: str                     # short, safe to log

    def __bool__(self) -> bool:
        return self.allowed


def permissions_for(role: Role | str) -> frozenset[Permission]:
    try:
        return ROLE_PERMISSIONS.get(Role(role), frozenset())
    except ValueError:
        return frozenset()


def authorize(role: Role | str, op: Op | str) -> Decision:
    """Decide whether `role` may perform `op`. Fails closed on any unknown input."""
    try:
        op = Op(op)
    except ValueError:
        return Decision(False, None, "unknown_operation")
    requirement = OP_REQUIREMENTS.get(op)
    if requirement is None:
        return Decision(False, None, "operation_not_mapped")
    try:
        role = Role(role)
    except ValueError:
        return Decision(False, None if requirement is SESSION_ONLY else requirement, "unknown_role")
    if requirement is SESSION_ONLY:
        return Decision(True, None, "session_only")
    if requirement in ROLE_PERMISSIONS.get(role, frozenset()):
        return Decision(True, requirement, "role_has_permission")
    return Decision(False, requirement, "role_lacks_permission")
