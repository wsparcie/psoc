"""Proxmox client tests (mocked HTTP)."""

from __future__ import annotations

from unittest.mock import patch, MagicMock

import pytest

from app.proxmox.client import list_vms, VMInfo


def _mock_client(nodes_data, qemu_data=None, lxc_data=None):
    responses = {
        "/nodes": {"data": nodes_data},
        "/nodes/pve/qemu": {"data": qemu_data or []},
        "/nodes/pve/lxc": {"data": lxc_data or []},
    }

    mock_resp = MagicMock()

    def _get(path, **kwargs):
        r = MagicMock()
        r.status_code = 200
        r.json.return_value = responses.get(path, {"data": []})
        r.raise_for_status = MagicMock()
        return r

    mock_client_inst = MagicMock()
    mock_client_inst.__enter__ = lambda s: mock_client_inst
    mock_client_inst.__exit__ = MagicMock(return_value=False)
    mock_client_inst.get.side_effect = _get
    return mock_client_inst


_NODES = [{"node": "pve"}]
_QEMU = [
    {"vmid": 100, "name": "ubuntu-server", "status": "running",
     "cpu": 0.05, "mem": 2 * 1024**3, "maxmem": 4 * 1024**3, "uptime": 86400},
    {"vmid": 101, "name": "win-vm", "status": "stopped",
     "cpu": 0, "mem": 0, "maxmem": 8 * 1024**3, "uptime": 0},
]


def test_list_vms_running():
    with patch("httpx.Client", return_value=_mock_client(_NODES, qemu_data=_QEMU)):
        vms = list_vms()
    assert any(v.name == "ubuntu-server" and v.status == "running" for v in vms)


def test_list_vms_stopped():
    with patch("httpx.Client", return_value=_mock_client(_NODES, qemu_data=_QEMU)):
        vms = list_vms()
    assert any(v.name == "win-vm" and v.status == "stopped" for v in vms)


def test_list_vms_mem_converted():
    with patch("httpx.Client", return_value=_mock_client(_NODES, qemu_data=_QEMU)):
        vms = list_vms()
    ubuntu = next(v for v in vms if v.name == "ubuntu-server")
    assert ubuntu.mem_mb == pytest.approx(2048.0, rel=0.01)


def test_list_vms_no_host_raises():
    import os
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(RuntimeError, match="PROXMOX_HOST"):
            list_vms()


def test_list_vms_lxc_included():
    lxc = [{"vmid": 200, "name": "ct-nginx", "status": "running",
             "cpu": 0.01, "mem": 512 * 1024**2, "maxmem": 1024**3, "uptime": 3600}]
    with patch("httpx.Client", return_value=_mock_client(_NODES, lxc_data=lxc)):
        vms = list_vms()
    assert any(v.name == "ct-nginx" and v.vm_type == "lxc" for v in vms)
