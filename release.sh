#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Makes internet-monitor.zip with only the files other people need.
set -euo pipefail
cd "$(dirname "$0")"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; mkdir -p "$T/internet-monitor/app"
cp README.md install.sh admin-step.sh "$T/internet-monitor/"; cp -R docs "$T/internet-monitor/"; [ ! -f LICENSE ] || cp LICENSE "$T/internet-monitor/"
cp -R app/locales "$T/internet-monitor/app/"; cp app/menubar.js app/{monitor,guard,i18n,devices,explain,names,test_monitor}.py app/capture.zeek app/index.html "$T/internet-monitor/app/"
if grep -rn "$USER" "$T"; then echo "Your user name is in the files above. Remove it first."; exit 1; fi
rm -f internet-monitor.zip; (cd "$T" && zip -qrX - internet-monitor) > internet-monitor.zip; unzip -l internet-monitor.zip
