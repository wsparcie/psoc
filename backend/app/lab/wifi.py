"""Import Wi-Fi observations for owned SSIDs only (external sensor results)."""

from sqlalchemy.orm import Session

from app.models import WifiObservation
from app.scope import OutOfScope
from app.scope_store import policy_from_session


def _int(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def import_networks(session: Session, networks: list[dict]) -> dict:
    policy = policy_from_session(session)
    imported = 0
    skipped = 0
    for network in networks:
        ssid = str(network.get("ssid") or "").strip()
        if not ssid:
            skipped += 1
            continue
        try:
            policy.check(ssid)
        except OutOfScope:
            skipped += 1
            continue
        session.add(
            WifiObservation(
                ssid=ssid,
                bssid=network.get("bssid"),
                encryption=network.get("encryption"),
                channel=_int(network.get("channel")),
                signal=_int(network.get("signal")),
                hidden=bool(network.get("hidden")),
            )
        )
        imported += 1
    session.commit()
    return {"imported": imported, "skipped": skipped}
