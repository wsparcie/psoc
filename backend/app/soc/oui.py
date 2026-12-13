"""MAC OUI vendor lookup from a bundled prefix table.

Only the top ~50 vendors relevant to home/lab networks are included.
For unknown prefixes returns None rather than making an external request.
"""

_OUI: dict[str, str] = {
    "00:00:AA": "Xerox",
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:1C:14": "VMware",
    "00:1C:42": "Parallels",
    "0A:00:27": "VirtualBox",
    "08:00:27": "VirtualBox",
    "00:15:5D": "Hyper-V",
    "BC:24:11": "Proxmox/QEMU",
    "52:54:00": "QEMU/KVM",
    "D0:EA:11": "MikroTik",
    "F4:1E:57": "MikroTik",
    "48:8F:5A": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "F0:2F:74": "ASUS",
    "08:BF:B8": "ASUS",
    "24:4B:FE": "ASUS",
    "FC:34:97": "ASUS",
    "18:FB:7B": "Dell",
    "14:18:77": "Dell",
    "F4:8E:38": "Dell",
    "24:6E:96": "Supermicro",
    "AC:1F:6B": "Supermicro",
    "FC:DE:90": "Samsung",
    "A4:A4:90": "Samsung",
    "84:57:33": "Samsung",
    "80:99:E7": "Sony",
    "D0:C6:37": "Intel",
    "8C:8D:28": "Intel",
    "A4:C3:F0": "Google",
    "F4:F5:D8": "Google/Nest",
    "18:B4:30": "Nest",
    "64:16:66": "Apple",
    "F0:18:98": "Apple",
    "A8:66:7F": "Apple",
    "38:C4:E8": "Hikvision",
    "E4:F1:4C": "Hikvision",
    "D8:FC:92": "Tuya",
    "50:02:91": "TP-Link",
    "98:DA:C4": "TP-Link",
    "10:9A:DD": "Ubiquiti",
    "E0:63:DA": "Ubiquiti",
    "00:FF:12": "OpenVPN",
    "02:00:4C": "Npcap",
}


def lookup_vendor(mac: str) -> str | None:
    if not mac:
        return None
    normalized = mac.upper().replace("-", ":")
    prefix = normalized[:8]
    return _OUI.get(prefix)
