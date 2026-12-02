"""Shodan/Censys/ZoomEye lookups. Keys come from the environment only."""

import base64
import json
import os
import urllib.request


class MissingKey(RuntimeError):
    pass


def default_fetcher(url: str, headers: dict) -> dict:
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def _parse_shodan(target: str, data: dict) -> dict:
    ports = []
    for item in data.get("data", []):
        module = (item.get("_shodan") or {}).get("module")
        ports.append(
            {"port": item.get("port"), "service": item.get("product") or module}
        )
    if not ports:
        ports = [{"port": port, "service": None} for port in data.get("ports", [])]
    return {
        "provider": "shodan",
        "target": target,
        "ports": ports,
        "hostnames": data.get("hostnames", []),
    }


def _parse_censys(target: str, data: dict) -> dict:
    services = (data.get("result") or {}).get("services") or []
    ports = [
        {"port": service.get("port"), "service": service.get("service_name")}
        for service in services
    ]
    return {"provider": "censys", "target": target, "ports": ports, "hostnames": []}


def _parse_zoomeye(target: str, data: dict) -> dict:
    ports = []
    for match in data.get("matches", []):
        info = match.get("portinfo") or {}
        ports.append({"port": info.get("port"), "service": info.get("service")})
    return {"provider": "zoomeye", "target": target, "ports": ports, "hostnames": []}


def lookup(provider: str, target: str, fetcher=default_fetcher) -> dict:
    if provider == "shodan":
        key = os.environ.get("SHODAN_API_KEY")
        if not key:
            raise MissingKey("SHODAN_API_KEY")
        data = fetcher(
            f"https://api.shodan.io/shodan/host/{target}?key={key}", {}
        )
        return _parse_shodan(target, data)

    if provider == "censys":
        api_id = os.environ.get("CENSYS_API_ID")
        secret = os.environ.get("CENSYS_API_SECRET")
        if not api_id or not secret:
            raise MissingKey("CENSYS_API_ID/CENSYS_API_SECRET")
        credentials = base64.b64encode(f"{api_id}:{secret}".encode()).decode()
        data = fetcher(
            f"https://search.censys.io/api/v2/hosts/{target}",
            {"Authorization": f"Basic {credentials}"},
        )
        return _parse_censys(target, data)

    if provider == "zoomeye":
        key = os.environ.get("ZOOMEYE_API_KEY")
        if not key:
            raise MissingKey("ZOOMEYE_API_KEY")
        data = fetcher(
            f"https://api.zoomeye.org/host/search?query=ip:{target}",
            {"API-KEY": key},
        )
        return _parse_zoomeye(target, data)

    raise ValueError(f"unknown provider: {provider}")
