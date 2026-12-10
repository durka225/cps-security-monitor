#!/usr/bin/env bash
set -euo pipefail
ctl=/usr/local/bin/cpsctl
catalog=/usr/local/share/cps-monitor/catalog.json
conf=/etc/cps-monitor
runtime=/run/cps-monitor
case "${1:-}" in
  start)
    install -d -o root -g cps-monitor -m 0750 "$runtime"
    "$ctl" compile "$conf/profile.yaml" --config-root "$conf" --catalog "$catalog" \
      -o "$runtime/profile.cpsb" --runtime "$runtime/runtime.json"
    chgrp cps-monitor "$runtime/runtime.json"
    chmod 0640 "$runtime/runtime.json"
    "$ctl" modules "$conf/profile.yaml" --config-root "$conf" --catalog "$catalog" > "$runtime/modules"
    if [[ -s "$runtime/modules" ]]; then
        modprobe cps_core
        while read -r requirement module; do
            if ! modprobe "$module"; then
                if [[ $requirement == required ]]; then exit 1; fi
                echo "Optional provider unavailable: $module" >&2
            fi
        done < "$runtime/modules"
        udevadm settle --timeout=10
        "$ctl" apply "$runtime/profile.cpsb"
    fi
    ;;
  stop)
    if [[ -e /dev/cps_control ]]; then
        "$ctl" stop
        "$ctl" reset
    fi
    ;;
  *) exit 2 ;;
esac
