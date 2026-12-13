"""Active Directory account disable/enable via LDAP.

Credentials from env: AD_LDAP_URL, AD_BIND_DN, AD_BIND_PASSWORD, AD_BASE_DN.
Only accounts within AD_BASE_DN scope are touched.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import ldap3  # type: ignore[import]


class ADActionError(Exception):
    pass


# UAC flag: account disabled
_UAC_DISABLED = 0x0002


@dataclass
class ADResult:
    action: str       # "disable" or "enable"
    username: str
    dn: str
    previous_uac: int


class ADClient:
    def __init__(self, ldap_url: str, bind_dn: str, bind_pw: str, base_dn: str) -> None:
        self._url = ldap_url
        self._bind_dn = bind_dn
        self._bind_pw = bind_pw
        self._base_dn = base_dn

    @classmethod
    def from_env(cls) -> "ADClient":
        url = os.environ.get("AD_LDAP_URL", "")
        dn = os.environ.get("AD_BIND_DN", "")
        pw = os.environ.get("AD_BIND_PASSWORD", "")
        base = os.environ.get("AD_BASE_DN", "")
        if not url:
            raise ADActionError("AD_LDAP_URL not set")
        return cls(url, dn, pw, base)

    def _connect(self) -> ldap3.Connection:
        server = ldap3.Server(self._url, get_info=ldap3.ALL)
        conn = ldap3.Connection(server, user=self._bind_dn, password=self._bind_pw, auto_bind=True)
        return conn

    def _find_dn(self, conn: ldap3.Connection, username: str) -> tuple[str, int]:
        conn.search(
            self._base_dn,
            f"(sAMAccountName={ldap3.utils.conv.escape_filter_chars(username)})",
            attributes=["userAccountControl", "distinguishedName"],
        )
        if not conn.entries:
            raise ADActionError(f"user not found: {username}")
        entry = conn.entries[0]
        dn = str(entry.entry_dn)
        # Ensure the DN is under our base_dn (scope guard)
        if not dn.lower().endswith(self._base_dn.lower()):
            raise ADActionError(f"DN {dn} outside base_dn scope")
        uac = int(entry["userAccountControl"].value)
        return dn, uac

    def disable(self, username: str) -> ADResult:
        conn = self._connect()
        dn, uac = self._find_dn(conn, username)
        new_uac = uac | _UAC_DISABLED
        conn.modify(dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [new_uac])]})
        if not conn.result["result"] == 0:
            raise ADActionError(f"LDAP modify failed: {conn.result['description']}")
        return ADResult(action="disable", username=username, dn=dn, previous_uac=uac)

    def enable(self, username: str) -> ADResult:
        conn = self._connect()
        dn, uac = self._find_dn(conn, username)
        new_uac = uac & ~_UAC_DISABLED
        conn.modify(dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [new_uac])]})
        if not conn.result["result"] == 0:
            raise ADActionError(f"LDAP modify failed: {conn.result['description']}")
        return ADResult(action="enable", username=username, dn=dn, previous_uac=uac)
