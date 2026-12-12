"""Parse OpenAPI/Swagger documents into a flat list of endpoints."""

import json

METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}

SPEC_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/swagger/v1/swagger.json",
    "/.well-known/openapi.json",
)


def parse_spec(document: object) -> dict | None:
    if not isinstance(document, dict):
        return None
    if not ("openapi" in document or "swagger" in document):
        return None
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return None

    endpoints = []
    for path, operations in paths.items():
        if not isinstance(operations, dict):
            continue
        for method in operations:
            if method.lower() in METHODS:
                endpoints.append({"method": method.upper(), "path": path})

    info = document.get("info") if isinstance(document.get("info"), dict) else {}
    return {
        "title": info.get("title"),
        "version": info.get("version"),
        "spec_version": document.get("openapi") or document.get("swagger"),
        "endpoints": endpoints,
    }


def looks_like_spec(response) -> dict | None:
    if response.status != 200 or not response.text:
        return None
    try:
        document = json.loads(response.text)
    except json.JSONDecodeError:
        return None
    return parse_spec(document)
