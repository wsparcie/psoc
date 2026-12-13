"""Docker container health client tests (mocked socket)."""

from __future__ import annotations

from unittest.mock import patch, MagicMock

import pytest

from app.docker.client import list_containers, ContainerStatus


_DOCKER_JSON = [
    {
        "Id": "abc123def456xyz",
        "Names": ["/nginx"],
        "Image": "nginx:1.25",
        "State": "running",
        "Status": "Up 2 hours (healthy)",
    },
    {
        "Id": "dead000000000000",
        "Names": ["/broken"],
        "Image": "myapp:latest",
        "State": "exited",
        "Status": "Exited (1) 5 minutes ago",
    },
]


def _mock_client(json_data):
    mock_resp = MagicMock()
    mock_resp.json.return_value = json_data
    mock_resp.raise_for_status = MagicMock()
    mock_client = MagicMock()
    mock_client.__enter__ = lambda s: mock_client
    mock_client.__exit__ = MagicMock(return_value=False)
    mock_client.get.return_value = mock_resp
    return mock_client


def test_list_containers_parses():
    with patch("httpx.Client", return_value=_mock_client(_DOCKER_JSON)):
        containers = list_containers()
    assert len(containers) == 2
    names = {c.name for c in containers}
    assert "nginx" in names
    assert "broken" in names


def test_list_containers_state():
    with patch("httpx.Client", return_value=_mock_client(_DOCKER_JSON)):
        containers = list_containers()
    nginx = next(c for c in containers if c.name == "nginx")
    assert nginx.state == "running"
    assert nginx.health == "healthy"


def test_list_containers_exited():
    with patch("httpx.Client", return_value=_mock_client(_DOCKER_JSON)):
        containers = list_containers()
    broken = next(c for c in containers if c.name == "broken")
    assert broken.state == "exited"


def test_list_containers_socket_error():
    with patch("httpx.Client", side_effect=Exception("socket not found")):
        with pytest.raises(RuntimeError, match="Docker API error"):
            list_containers()


def test_list_containers_unhealthy_detected():
    data = [{
        "Id": "aaa111",
        "Names": ["/sick"],
        "Image": "app:1",
        "State": "running",
        "Status": "Up 1 hour (unhealthy)",
    }]
    with patch("httpx.Client", return_value=_mock_client(data)):
        containers = list_containers()
    assert containers[0].health == "unhealthy"
