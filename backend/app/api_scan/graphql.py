"""Detect GraphQL endpoints and whether introspection is enabled."""

import json

GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/graphql/", "/v1/graphql")
INTROSPECTION_QUERY = {"query": "query { __schema { queryType { name } } }"}


def introspection_enabled(response) -> bool:
    if response.status != 200 or not response.text:
        return False
    try:
        payload = json.loads(response.text)
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, dict):
        return False
    data = payload.get("data")
    return isinstance(data, dict) and "__schema" in data
