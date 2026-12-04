#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
profile=${1:-pi5}
case "$profile" in pi5|qemu|userspace) ;; *) echo "Use pi5, qemu or userspace" >&2; exit 2 ;; esac
if [[ $EUID -ne 0 ]]; then
    echo "Run the install step as root after building as a regular user." >&2
    exit 1
fi
if [[ ! -x "$root/build/cpp/cps-monitor-daemon" ]]; then
    echo "Build the daemon with CMake before installing." >&2
    exit 1
fi
if [[ ! -r "$root/frontend/dist/index.html" ]] || ! grep -q 'src="/assets/' "$root/frontend/dist/index.html"; then
    echo "Build the live UI with npm run build in frontend/." >&2
    exit 1
fi
if [[ $profile != userspace ]]; then
    command -v modinfo >/dev/null
    for module in cps_core cps_pci cps_usb cps_net cps_module; do
        if [[ $(modinfo -F vermagic "$root/kernel/$module.ko" | cut -d' ' -f1) != "$(uname -r)" ]]; then
            echo "Missing or incompatible $module.ko for $(uname -r)" >&2
            exit 1
        fi
    done
fi
getent group cps-monitor >/dev/null || groupadd --system cps-monitor
id cps-monitor >/dev/null 2>&1 || useradd --system --gid cps-monitor --home-dir /var/lib/cps-monitor --shell /usr/sbin/nologin cps-monitor
if systemctl is-active --quiet cps-monitor.service; then systemctl stop cps-monitor.service; fi
install -d -m 0755 /usr/local/lib/cps-monitor /usr/local/share/cps-monitor/ui
install -d -m 0750 -o root -g root /etc/cps-monitor /etc/cps-monitor/policies
install -d -m 0750 -o cps-monitor -g cps-monitor /var/lib/cps-monitor
if [[ ! -e /etc/cps-monitor/profile.yaml ]]; then
    install -m 0640 "$root/profiles/$profile.yaml" /etc/cps-monitor/profile.yaml
fi
if [[ ! -e /etc/cps-monitor/policies/default.yaml ]]; then
    install -m 0640 "$root/policies/default.yaml" /etc/cps-monitor/policies/default.yaml
fi
if [[ $profile == qemu && ! -e /etc/cps-monitor/fim-demo ]]; then
    install -d -o root -g cps-monitor -m 0750 /etc/cps-monitor/fim-demo
    printf '%s\n' '{"monitor":"qemu-fixture"}' > /etc/cps-monitor/fim-demo/config.json
    chgrp cps-monitor /etc/cps-monitor/fim-demo/config.json
    chmod 0640 /etc/cps-monitor/fim-demo/config.json
fi
# Permit directory traversal for the QEMU fixture without opening administrative configuration files.
if [[ $profile == qemu ]]; then
    chgrp cps-monitor /etc/cps-monitor
fi
cmake --install "$root/build/cpp" --prefix /usr/local
ldconfig
while IFS= read -r -d '' asset; do
    install -D -m 0644 "$asset" "/usr/local/share/cps-monitor/ui/${asset#"$root/frontend/dist/"}"
done < <(find "$root/frontend/dist" -type f -print0)
install -m 0755 "$root/deploy/activate.sh" /usr/local/lib/cps-monitor/activate
if [[ $profile != userspace ]]; then
    install -d "/lib/modules/$(uname -r)/updates/cps-monitor"
    for file in "$root"/kernel/cps_*.ko; do
        install -m 0644 "$file" "/lib/modules/$(uname -r)/updates/cps-monitor/"
    done
    depmod -a
fi
install -m 0644 "$root"/deploy/systemd/cps-monitor*.service /etc/systemd/system/
install -m 0644 "$root/deploy/udev/70-cps-monitor.rules" /etc/udev/rules.d/
udevadm control --reload
if [[ -e /dev/cps_monitor ]]; then udevadm trigger --action=add --subsystem-match=misc --sysname-match=cps_monitor; fi
systemctl daemon-reload
systemctl enable --now cps-monitor.service
