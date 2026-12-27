"""Host-owned identity and grants shared by offline memory stores."""

from threading import RLock
from types import MappingProxyType
from hub.contracts import Tier
from hub.security.gateway import GatewayDenied

OPS_ACTORS = frozenset({"jarvis", "jarvis_admin", "claude", "codex"})
ACTORS = OPS_ACTORS | {"public_worker"}
PRINCIPALS = {
    actor: (Tier.PRIVATE, Tier.OPS, Tier.PUBLIC)
    if actor == "jarvis"
    else (Tier.OPS, Tier.PUBLIC)
    if actor in OPS_ACTORS
    else (Tier.PUBLIC,)
    for actor in ACTORS
}
_UNSET = object()
OPS = Tier.OPS.value
PUBLIC = Tier.PUBLIC.value

# Draft operations are local to the sandbox; projection operations are distinct.
GRANTS = MappingProxyType(
    {
        actor: frozenset(
            (
                {(OPS, "read"), (OPS, "write"), (OPS, "revoke_own"), (PUBLIC, "read")}
                if actor in OPS_ACTORS
                else {
                    (PUBLIC, "draft_read"),
                    (PUBLIC, "draft_write"),
                    (PUBLIC, "draft_revoke"),
                    (PUBLIC, "read"),
                    (PUBLIC, "publish"),
                }
            )
            | (
                {
                    (OPS, "revoke_any"),
                    (PUBLIC, "publish"),
                    (PUBLIC, "revoke_any"),
                    (PUBLIC, "submit"),
                }
                if actor == "jarvis"
                else set()
            )
        )
        for actor in ACTORS
    }
)


class MemoryPolicy:
    def __init__(self, approvals):
        self._approvals = approvals
        self._status = dict.fromkeys(ACTORS, "active")
        self._events = []
        self.lock = RLock()

    def active(self, actor):
        with self.lock:
            return type(actor) is str and self._status.get(actor) == "active"

    def decide(self, actor, tier, op, *, identity_status=_UNSET, grants=_UNSET):
        # Optional inputs can only further restrict host-owned state.
        with self.lock:
            allowed = self.active(actor) and (tier, op) in GRANTS[actor]
            if identity_status is not _UNSET:
                allowed = allowed and identity_status == "active"
            if grants is not _UNSET:
                allowed = allowed and grants is not None and (tier, op) in grants
            return "allow" if allowed else "deny"

    def require(self, actor, tier, op):
        if self.decide(actor, tier, op) != "allow":
            raise GatewayDenied("denied")

    def _set_identity(self, authority, actor, status):
        self._approvals.require_owner(authority)
        with self.lock:
            if actor not in self._status:
                raise GatewayDenied("denied")
            self._status[actor] = status
            self._events.append((actor, status))

    def revoke_identity(self, authority, actor):
        self._set_identity(authority, actor, "revoked")

    def restore_identity(self, authority, actor):
        self._set_identity(authority, actor, "active")
