"""Response action execution and revert logic.

Supported action kinds:
  routeros_block   — add IP to MikroTik address-list
  routeros_unblock — remove IP from MikroTik address-list (revert of block)
  ad_disable       — disable AD account via LDAP
  ad_enable        — enable AD account via LDAP (revert of disable)

Every execute/revert call is scope-checked and audit-logged by the API layer.
"""

from __future__ import annotations

from typing import Any

from app.response.ad_disable import ADClient, ADActionError
from app.response.routeros_block import RouterOSBlockClient, RouterOSBlockError
from app.scope import Scope


SUPPORTED_KINDS = frozenset(
    ["routeros_block", "routeros_unblock", "ad_disable", "ad_enable"]
)


class ActionError(Exception):
    pass


def execute_action(kind: str, params: dict[str, Any], scope: Scope) -> dict[str, Any]:
    """Execute a response action. Returns a result dict stored in the DB."""
    if kind not in SUPPORTED_KINDS:
        raise ActionError(f"unknown action kind: {kind}")

    if kind in ("routeros_block", "routeros_unblock"):
        ip = params.get("ip", "")
        list_name = params.get("list_name", "soc-block")
        if not ip:
            raise ActionError("ip required")
        if not scope.check(ip):
            raise ActionError(f"scope rejected {ip}")
        client = RouterOSBlockClient.from_env()
        try:
            if kind == "routeros_block":
                comment = params.get("comment", "soc-center block")
                result = client.block(ip, list_name, comment=comment)
            else:
                result = client.unblock(ip, list_name)
        except RouterOSBlockError as exc:
            raise ActionError(str(exc)) from exc
        return {
            "action": result.action,
            "target_ip": result.target_ip,
            "list_name": result.list_name,
            "entry_id": result.entry_id,
        }

    if kind in ("ad_disable", "ad_enable"):
        username = params.get("username", "")
        if not username:
            raise ActionError("username required")
        client = ADClient.from_env()
        try:
            if kind == "ad_disable":
                result = client.disable(username)
            else:
                result = client.enable(username)
        except ADActionError as exc:
            raise ActionError(str(exc)) from exc
        return {
            "action": result.action,
            "username": result.username,
            "dn": result.dn,
            "previous_uac": result.previous_uac,
        }

    raise ActionError(f"unhandled kind: {kind}")  # unreachable


def revert_kind(kind: str) -> str:
    """Return the kind that undoes this action."""
    mapping = {
        "routeros_block": "routeros_unblock",
        "routeros_unblock": "routeros_block",
        "ad_disable": "ad_enable",
        "ad_enable": "ad_disable",
    }
    return mapping.get(kind, kind)
