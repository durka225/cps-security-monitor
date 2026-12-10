#!/usr/bin/env python3
"""Operate only the private CPS lab socket and fixed demonstration devices."""
import argparse
import json
import socket

ACTIONS = {
    "usb-add": ("device_add", {"driver": "usb-tablet", "id": "cps_tablet", "bus": "xhci.0"}),
    "usb-del": ("device_del", {"id": "cps_tablet"}),
    "pci-add": ("device_add", {"driver": "pci-testdev", "id": "cps_pci_fixture", "bus": "cpshotplug"}),
    "pci-del": ("device_del", {"id": "cps_pci_fixture"}),
    "poweroff": ("system_powerdown", {}),
}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("action", choices=ACTIONS)
parser.add_argument("--socket", default="/state/qmp.sock")
args = parser.parse_args()
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(8)
    sock.connect(args.socket)
    with sock.makefile("rwb", buffering=0) as channel:
        hello = json.loads(channel.readline())
        if "QMP" not in hello:
            raise SystemExit("Missing QMP greeting")

        def command(name, params=None):
            request = {"execute": name, "id": name}
            if params:
                request["arguments"] = params
            channel.write(json.dumps(request).encode() + b"\n")
            while line := channel.readline():
                answer = json.loads(line)
                if answer.get("id") != name:
                    continue
                if "error" in answer:
                    raise SystemExit(answer["error"]["desc"])
                return answer["return"]
            raise SystemExit("QMP closed")

        command("qmp_capabilities")
        command(*ACTIONS[args.action])
