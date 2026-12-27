#!/usr/bin/env bash
# Run under systemd-inhibit. Do not block low-battery power management.
set -eu
while kill -0 "$1" 2>/dev/null; do
  for battery in /sys/class/power_supply/*; do
    if [[ -r "$battery/status" && -r "$battery/capacity" ]] &&
       [[ $(<"$battery/status") == Discharging && $(<"$battery/capacity") -le 20 ]]; then
      echo "Released sleep protection at low battery"
      exit 0
    fi
  done
  touch "$2/awake"
  sleep 15
done
