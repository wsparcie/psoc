"""Tests for response action execution using fake clients (no real hosts)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from app.response.actions import ActionError, execute_action, revert_kind
from app.response.routeros_block import BlockResult, RouterOSBlockError
from app.response.ad_disable import ADResult, ADActionError
from app.scope import Scope


SCOPE = Scope(allow=("10.0.0.0/8",), deny=())
OUT_OF_SCOPE = Scope(allow=("192.168.0.0/24",), deny=())


# ---------------------------------------------------------------------------
# RouterOS block / unblock
# ---------------------------------------------------------------------------

class FakeRouterOSClient:
    def __init__(self) -> None:
        self.blocked: dict[str, str] = {}  # ip -> entry_id

    def block(self, ip: str, list_name: str, comment: str = "", scope=None) -> BlockResult:
        if scope and not scope.check(ip):
            raise RouterOSBlockError(f"scope rejected {ip}")
        eid = f"*{len(self.blocked) + 1}"
        self.blocked[ip] = eid
        return BlockResult(action="block", target_ip=ip, list_name=list_name, entry_id=eid)

    def unblock(self, ip: str, list_name: str) -> BlockResult:
        self.blocked.pop(ip, None)
        return BlockResult(action="unblock", target_ip=ip, list_name=list_name, entry_id=None)


def test_routeros_block_scope_ok():
    fake = FakeRouterOSClient()
    with patch("app.response.actions.RouterOSBlockClient.from_env", return_value=fake):
        result = execute_action("routeros_block", {"ip": "10.0.1.5", "list_name": "soc-block"}, SCOPE)
    assert result["action"] == "block"
    assert result["target_ip"] == "10.0.1.5"
    assert "10.0.1.5" in fake.blocked


def test_routeros_block_scope_rejected():
    fake = FakeRouterOSClient()
    with patch("app.response.actions.RouterOSBlockClient.from_env", return_value=fake):
        with pytest.raises(ActionError, match="scope rejected"):
            execute_action("routeros_block", {"ip": "10.0.1.5", "list_name": "soc-block"}, OUT_OF_SCOPE)


def test_routeros_unblock():
    fake = FakeRouterOSClient()
    fake.blocked["10.0.1.5"] = "*1"
    with patch("app.response.actions.RouterOSBlockClient.from_env", return_value=fake):
        result = execute_action("routeros_unblock", {"ip": "10.0.1.5", "list_name": "soc-block"}, SCOPE)
    assert result["action"] == "unblock"
    assert "10.0.1.5" not in fake.blocked


def test_routeros_block_missing_ip():
    fake = FakeRouterOSClient()
    with patch("app.response.actions.RouterOSBlockClient.from_env", return_value=fake):
        with pytest.raises(ActionError, match="ip required"):
            execute_action("routeros_block", {}, SCOPE)


# ---------------------------------------------------------------------------
# AD disable / enable
# ---------------------------------------------------------------------------

class FakeADClient:
    def __init__(self) -> None:
        self.disabled: set[str] = set()

    def disable(self, username: str) -> ADResult:
        self.disabled.add(username)
        return ADResult(action="disable", username=username, dn=f"CN={username},DC=lab,DC=local", previous_uac=512)

    def enable(self, username: str) -> ADResult:
        self.disabled.discard(username)
        return ADResult(action="enable", username=username, dn=f"CN={username},DC=lab,DC=local", previous_uac=514)


def test_ad_disable():
    fake = FakeADClient()
    with patch("app.response.actions.ADClient.from_env", return_value=fake):
        result = execute_action("ad_disable", {"username": "jdoe"}, SCOPE)
    assert result["action"] == "disable"
    assert result["username"] == "jdoe"
    assert "jdoe" in fake.disabled


def test_ad_enable():
    fake = FakeADClient()
    fake.disabled.add("jdoe")
    with patch("app.response.actions.ADClient.from_env", return_value=fake):
        result = execute_action("ad_enable", {"username": "jdoe"}, SCOPE)
    assert result["action"] == "enable"
    assert "jdoe" not in fake.disabled


def test_ad_disable_missing_username():
    fake = FakeADClient()
    with patch("app.response.actions.ADClient.from_env", return_value=fake):
        with pytest.raises(ActionError, match="username required"):
            execute_action("ad_disable", {}, SCOPE)


# ---------------------------------------------------------------------------
# revert_kind
# ---------------------------------------------------------------------------

def test_revert_kind_roundtrip():
    assert revert_kind("routeros_block") == "routeros_unblock"
    assert revert_kind("routeros_unblock") == "routeros_block"
    assert revert_kind("ad_disable") == "ad_enable"
    assert revert_kind("ad_enable") == "ad_disable"


# ---------------------------------------------------------------------------
# unknown kind
# ---------------------------------------------------------------------------

def test_unknown_kind():
    with pytest.raises(ActionError, match="unknown action kind"):
        execute_action("not_a_thing", {}, SCOPE)
