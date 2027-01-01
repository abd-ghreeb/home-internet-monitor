#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Sets up Internet Monitor for this user and starts it at login.
#   bash install.sh            set up, step by step
#   bash install.sh --update   copy a newer version over the installed one, no questions
#   bash install.sh --status   show what is working
#   bash install.sh --remove   stop and remove it (asks before touching your data)
set -euo pipefail
cd "$(dirname "$0")"
HOME_DIR="$HOME/Library/Application Support/HomeInternetMonitor"
LABEL=local.home-internet-monitor
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
URL=http://127.0.0.1:8377
say() { printf '\n\033[1m%s\033[0m\n' "$1"; }
ask() { local a; read -r -p "$1 " a || a=""; case "${a:-$2}" in y|Y|yes|Yes|YES) return 0;; *) return 1;; esac; }
number() { # question, default, lowest, highest
  local a; while :; do read -r -p "$1 [$2] " a || a=""; a="${a:-$2}"
    if [[ "$a" =~ ^[0-9]{1,6}$ ]] && [ "$((10#$a))" -ge "$3" ] && [ "$((10#$a))" -le "$4" ]; then REPLY=$((10#$a)); return; fi
    echo "Enter a whole number from $3 to $4."; done; }
zeek() { [ -x /opt/homebrew/bin/zeek ] || [ -x /usr/local/bin/zeek ]; }
live() { curl -s -m 5 "$URL/api/live" 2>/dev/null | /usr/bin/python3 -c "import json,sys; d=json.load(sys.stdin); print(d['$1'])" 2>/dev/null || true; }

status() {
  say "Status"
  [ "$(live programs_ok)" = True ] && echo "✓ Data use by program" || echo "✗ Data use by program is not being recorded. Details: $HOME_DIR/data/log.txt"
  if [ "$(live sites_ok)" = True ]; then echo "✓ Data use by website"; else echo "✗ Data use by website is off: $(live sites_error)"; fi
  [ -x /Library/PrivilegedHelperTools/$LABEL.block ] && echo "✓ Disconnecting websites" || echo "✗ Disconnecting websites needs the admin step"
  case "$(cat /var/run/home-internet-monitor.devices 2>/dev/null)" in
    on) echo "✓ Recording other devices that use this Mac as their router" ;;
    "") echo "- Recording other devices is off" ;;
    *) echo "✗ Recording other devices: $(cut -d' ' -f2- /var/run/home-internet-monitor.devices)" ;;
  esac
  case "$(cat /var/run/home-internet-monitor.awake 2>/dev/null)" in
    on) echo "✓ Keeps running with the lid closed" ;;
    battery) echo "- Running with the lid closed waits for mains power" ;;
  esac
  echo; echo "Dashboard: $URL"
}

copy_and_start() {
  launchctl bootout "gui/$UID/$LABEL" 2>/dev/null || true
  mkdir -p "$HOME_DIR/app" "$HOME_DIR/data" "$HOME/Library/LaunchAgents"
  chmod 700 "$HOME_DIR" "$HOME_DIR/data"
  cp -R app/locales "$HOME_DIR/app/"
  cp app/i18n.py app/monitor.py app/guard.py app/menubar.js app/devices.py app/explain.py app/names.py app/capture.zeek app/index.html "$HOME_DIR/app/"
  cp admin-step.sh "$HOME_DIR/"
  cat > "$PLIST" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>$HOME_DIR/app/monitor.py</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>10</integer>
<key>StandardOutPath</key><string>$HOME_DIR/data/log.txt</string>
<key>StandardErrorPath</key><string>$HOME_DIR/data/log.txt</string>
</dict></plist>
P
  plutil -lint -s "$PLIST"
  sleep 1
  launchctl bootstrap "gui/$UID" "$PLIST"
  for i in $(seq 20); do [ "$(live programs_ok)" = True ] && return; sleep 1; done
  echo "The monitor did not start. Details: $HOME_DIR/data/log.txt"; exit 1
}

[ "$(id -u)" != 0 ] || { echo "Run this without sudo. It asks for your password when it needs it."; exit 1; }
case "${1:-}" in
  --status) status; exit 0 ;;
  --update) copy_and_start; echo "Updated: $URL"; exit 0 ;;
  --remove)
    if [ -e /Library/PrivilegedHelperTools/$LABEL.block ] || [ -e /Library/LaunchDaemons/$LABEL.capture.plist ]; then
      echo "Your Mac password is needed to remove the admin part."
      sudo bash admin-step.sh --remove || { echo "The admin part was not removed, so nothing else was changed. Try again."; exit 1; }
    fi
    launchctl bootout "gui/$UID/$LABEL" 2>/dev/null || true
    rm -f "$PLIST" "$HOME_DIR/admin-step.sh"; rm -rf "$HOME_DIR/app"
    if ask "Also delete the recorded usage history? This cannot be undone. [y/N]" n; then rm -rf "$HOME_DIR"; fi
    echo "Removed."; exit 0 ;;
  "") ;;
  *) echo "Unknown option: $1"; exit 1 ;;
esac
[ -t 0 ] || { echo "Run this in Terminal, so it can ask you a few questions."; exit 1; }

say "1 of 4  Checking this Mac"
[ "$(uname)" = Darwin ] || { echo "Internet Monitor works on macOS only."; exit 1; }
if ! xcode-select -p >/dev/null 2>&1 || ! /usr/bin/python3 -c 'import sqlite3' 2>/dev/null; then
  echo "Apple's free Command Line Tools are needed. Install them with this command, then run the installer again:"
  echo "  xcode-select --install"; exit 1
fi
echo "✓ macOS $(sw_vers -productVersion) and Python"
if zeek; then echo "✓ Zeek, which reads website names"
else
  echo "Zeek is a free program that reads website names. Without it you see programs, but no websites or other devices."
  BREW="$(command -v brew || ls /opt/homebrew/bin/brew /usr/local/bin/brew 2>/dev/null | head -1 || true)"
  if [ -z "$BREW" ]; then echo "To add it, install Homebrew from https://brew.sh, then run this installer again."
    ask "Continue without websites for now? [y/N]" n || exit 0
  elif ask "Install Zeek now with Homebrew? [Y/n]" y; then "$BREW" install zeek || echo "Zeek was not installed. Continuing without it."; fi
fi

say "2 of 4  Starting the monitor"
NEW=1; [ -e "$HOME_DIR/data/usage.db" ] && NEW=""
copy_and_start
echo "✓ Running, and starts by itself when you log in"

if [ -n "$NEW" ]; then
  say "3 of 4  Your internet plan"
  number "Monthly data limit in GB? If you have no limit, enter an amount to compare with." 1000 1 100000; cap=$REPLY
  number "Day of the month it resets?" 1 1 28; day=$REPLY
  curl -sf -m 5 -H 'Content-Type: application/json' -d "{\"cap_gb\":$cap,\"reset_day\":$day}" "$URL/api/settings" >/dev/null && echo "✓ Saved. You can change this in Settings." || echo "Could not save this. Enter it in Settings on the dashboard."
else say "3 of 4  Your internet plan"; echo "✓ Keeping your settings and history"; fi

say "4 of 4  Websites and other devices"
echo "This step needs your Mac password. It lets the monitor read website names (never page contents)"
echo "and disconnect websites you choose. The monitor itself never runs with admin rights."
if zeek && ask "Turn this on? [Y/n]" y; then
  echo; echo "Optional: record data use of other devices, such as phones and TVs. Their traffic then passes through this Mac,"
  echo "so they lose internet while it sleeps or is away. Nothing changes for a device until you change its Wi-Fi settings."
  echo "Record only devices that are yours, or whose owners agree."
  more=(); ask "Turn on recording of other devices? [y/N]" n && more=(--devices)
  sudo bash "$HOME_DIR/admin-step.sh" ${more[@]+"${more[@]}"} || echo "This step did not finish. You can run the installer again at any time."
  for i in $(seq 30); do [ "$(live sites_ok)" = True ] && break; sleep 1; done
fi
status
open "$URL"
