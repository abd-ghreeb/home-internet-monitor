#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run with sudo. Does the things that need admin rights, so the monitor itself never runs as root:
#   1. lets ONE user read network packets, so websites can be recorded
#   2. installs a small firewall helper, so websites can be disconnected
# It adds rules only in their own section; macOS's firewall settings file is not changed.
#   3. only with --devices: passes on the traffic of devices you point at this Mac, so their data use can be recorded
#   sudo ./admin-step.sh                turn on, or update (keeps the choice made for 3)
#   sudo ./admin-step.sh --devices      also turn on 3, for the network this Mac is on now
#   sudo ./admin-step.sh --no-devices   turn off 3
#   sudo ./admin-step.sh --lid          also let this Mac keep running with its lid closed, on mains power only,
#                                       while that is switched on in the dashboard's Settings
#   sudo ./admin-step.sh --no-lid       turn that off
#   sudo ./admin-step.sh --remove       turn everything off
set -euo pipefail
LABEL=local.home-internet-monitor.capture
PLIST=/Library/LaunchDaemons/$LABEL.plist
[ "$(id -u)" = 0 ] && [ -n "${SUDO_UID:-}" ] && [ "$SUDO_UID" != 0 ] || { echo "Run this from your own account with: sudo ./admin-step.sh"; exit 1; }
BLOCK=local.home-internet-monitor.block
BLOCK_PLIST=/Library/LaunchDaemons/$BLOCK.plist
HELPER=/Library/PrivilegedHelperTools/$BLOCK
LIST="$(dscl . -read /Users/"$SUDO_USER" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')/Library/Application Support/HomeInternetMonitor/data/blocked.txt"
RUN=/var/run/home-internet-monitor
AWAKE=local.home-internet-monitor.awake
AWAKE_PLIST=/Library/LaunchDaemons/$AWAKE.plist
AWAKE_HELPER=/Library/PrivilegedHelperTools/$AWAKE
AWAKE_MARK=/var/db/home-internet-monitor.awake
LID=""; [ ! -e $AWAKE_PLIST ] || LID=1
HOME_ROUTER="$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:3' $BLOCK_PLIST 2>/dev/null || true)"
case "${1:-}" in
  ""|--remove) ;;
  --lid) LID=1 ;;
  --no-lid) LID="" ;;
  --no-devices) HOME_ROUTER="" ;;
  --devices)
    GW="$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')"; PORT="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
    case "$PORT" in en*) ;; *) echo "Connect this Mac to your home network first, and turn off any VPN."; exit 1;; esac
    ping -n -c 1 -t 2 "$GW" >/dev/null 2>&1 || true
    HOME_ROUTER="$(arp -n "$GW" 2>/dev/null | awk '{print $4}' | grep -E '^[0-9a-f]{1,2}(:[0-9a-f]{1,2}){5}$' || true)"
    [ -n "$HOME_ROUTER" ] || { echo "Could not find your router. Check the network connection and try again."; exit 1; } ;;
  *) echo "Unknown option: $1"; exit 1 ;;
esac
launchctl bootout system/$LABEL 2>/dev/null || true
launchctl bootout system/$BLOCK 2>/dev/null || true
launchctl bootout system/$AWAKE 2>/dev/null || true
# Gives sleep back to macOS, if it was the lid option that held it.
lid_off() { if [ -e $AWAKE_MARK ]; then pmset -a disablesleep 0; rm -f $AWAKE_MARK; fi; rm -f $AWAKE_PLIST $AWAKE_HELPER $RUN.awake; }
# Puts back the two network settings that step 3 changes, if it was step 3 that changed them.
forwarding_off() { if [ -e $RUN.forwarding ]; then sysctl -q net.inet.ip.forwarding=0 net.inet.ip.redirect=1 >/dev/null; rm -f $RUN.forwarding; fi; rm -f $RUN.devices; }

if [ "${1:-}" = "--remove" ]; then
  rm -f $PLIST; chown root:wheel /dev/bpf*; chmod 600 /dev/bpf*
  pfctl -q -a com.apple/home-internet-monitor -F all 2>/dev/null || true
  [ -s /var/run/home-internet-monitor.token ] && pfctl -q -X "$(cat /var/run/home-internet-monitor.token)" 2>/dev/null || true
  forwarding_off; lid_off
  rm -f "$BLOCK_PLIST" "$HELPER" /var/run/home-internet-monitor.token /var/run/home-internet-monitor.status
  echo "Packet access is off, and no website is blocked. Devices you pointed at this Mac need their Wi-Fi set back to automatic."; exit 0
fi
if ! fdesetup isactive >/dev/null; then
  echo "FileVault is off, so anyone who takes this Mac could read the website history stored on it."
  echo "Best: turn it on first in System Settings > Privacy & Security > FileVault, then run this again."
  read -r -p "Continue without it? Type yes to continue: " a || a=""
  [ "$a" = yes ] || { echo "Stopped. Nothing was turned on."; exit 1; }
fi
# Root runs only Apple's own tools and the root-owned helper below, never a file the user can change.
cat > $PLIST <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$LABEL</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>
<string>/usr/sbin/chown $SUDO_UID /dev/bpf* ; /bin/chmod 600 /dev/bpf*</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
P
chown root:wheel $PLIST; chmod 644 $PLIST
launchctl bootstrap system $PLIST

mkdir -p /Library/PrivilegedHelperTools
cat > "$HELPER" <<'H'
#!/bin/sh
# Reads a list of addresses (data only) and blocks exactly those. $1 = list file, $2 = its owner.
# $3 = hardware address of the home router, or empty. If set, and this Mac is at home, other devices' traffic is passed on.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
ANCHOR=com.apple/home-internet-monitor
STATUS=/var/run/home-internet-monitor.status
TOKEN=/var/run/home-internet-monitor.token
FORWARD=/var/run/home-internet-monitor.forwarding
DEVICES=/var/run/home-internet-monitor.devices
WORK=$(mktemp -d /var/run/him.XXXXXX) || exit 1
trap 'rm -rf "$WORK"' EXIT
sudo -n -u "#$2" head -c 100000 "$1" > "$WORK/list" 2>/dev/null  # read with the user's rights, not root's
SUM=$(md5 -q "$WORK/list")
# Single addresses only: no ranges, names or options can get through.
grep -E '^[0-9a-fA-F.:]{3,45}$' "$WORK/list" | head -n 2000 > "$WORK/ips"
say() { echo "$SUM $1" > "$WORK/s"; chmod 644 "$WORK/s"; mv "$WORK/s" "$STATUS"; }

answer() { echo "$1" > "$WORK/d"; chmod 644 "$WORK/d"; mv "$WORK/d" "$DEVICES"; }

# Other devices: only on the home network, and never while a VPN has the connection.
NAT="" WHY=""
if [ -n "${3:-}" ]; then
  for try in 1 2 3 4 5; do
    PORT=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}'); GW=$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')
    [ -n "$GW" ] && ping -n -c 1 -t 1 "$GW" >/dev/null 2>&1
    IP=$(ipconfig getifaddr "$PORT" 2>/dev/null); SEEN=$(arp -n "$GW" 2>/dev/null | awk '{print $4}')
    case "$PORT" in en*) [ -n "$IP" ] && [ -n "$SEEN" ] && break ;; esac
    sleep 2
  done
  case "$PORT" in
    en*) if [ -z "$IP" ]; then WHY="This Mac has no network connection"
         elif [ "$SEEN" != "$3" ]; then WHY="This Mac is not on the home network, so other devices are not recorded"
         else NAT="no nat on $PORT inet from $IP to any
nat on $PORT inet from $PORT:network to ! $PORT:network -> $IP port 20000:29999"; fi ;;
    "") WHY="This Mac has no network connection" ;;
    *) WHY="A VPN is on, so other devices are not recorded" ;;
  esac
fi
stop_forwarding() { if [ -e $FORWARD ]; then sysctl net.inet.ip.forwarding=0 net.inet.ip.redirect=1 >/dev/null; rm -f $FORWARD; fi; }
if [ -z "$NAT" ]; then
  stop_forwarding
  if [ -n "$WHY" ]; then answer "problem $WHY"; else rm -f $DEVICES; fi
fi

if [ ! -s "$WORK/ips" ] && [ -z "$NAT" ]; then
  pfctl -q -a $ANCHOR -F all 2>/dev/null
  [ -s $TOKEN ] && pfctl -q -X "$(cat $TOKEN)" 2>/dev/null; rm -f $TOKEN
  say ok; exit 0
fi
if [ ! -s $TOKEN ]; then
  pfctl -E 2>&1 | sed -n 's/^Token : //p' > $TOKEN
fi
if ! pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then
  WHY="Another app, such as a VPN, has replaced the macOS firewall rules"
  [ -n "$NAT" ] && { stop_forwarding; answer "problem $WHY"; }
  say "$WHY"; exit 0
fi
# Answers packets to a blocked address with a reset, so programs see the connection close at once.
{ [ -s "$WORK/ips" ] && echo "table <blocked> { $(tr '\n' ' ' < "$WORK/ips") }"
  [ -n "$NAT" ] && echo "$NAT"
  [ -s "$WORK/ips" ] && echo "block return quick from any to <blocked>"; } > "$WORK/rules"
if pfctl -q -a $ANCHOR -f "$WORK/rules" 2> "$WORK/err"; then
  while read -r ip; do pfctl -q -k 0.0.0.0/0 -k "$ip"; done < "$WORK/ips" 2>/dev/null
  if [ -n "$NAT" ]; then
    if [ "$(sysctl -n net.inet.ip.forwarding)" = 0 ]; then touch $FORWARD; sysctl net.inet.ip.forwarding=1 >/dev/null; fi
    sysctl net.inet.ip.redirect=0 >/dev/null  # do not tell devices to skip this Mac
    if [ "$(sysctl -n net.inet.ip.forwarding)" = 1 ]; then answer on; else answer "problem macOS did not allow passing on traffic"; fi
  fi
  say ok
else
  WHY="The firewall refused the rules: $(grep -v -e '^$' -e 'Use of -f' -e 'present in' -e 'See /etc' "$WORK/err" | head -1 | cut -c1-120)"
  [ -n "$NAT" ] && { stop_forwarding; answer "problem $WHY"; }
  say "$WHY"
fi
H
chown root:wheel "$HELPER"; chmod 755 "$HELPER"
cat > $BLOCK_PLIST <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$BLOCK</string>
<key>ProgramArguments</key><array><string>$HELPER</string><string>$LIST</string><string>$SUDO_UID</string><string>$HOME_ROUTER</string></array>
<key>RunAtLoad</key><true/><key>WatchPaths</key><array><string>$LIST</string></array>
<key>ThrottleInterval</key><integer>1</integer>
</dict></plist>
P
chown root:wheel $BLOCK_PLIST; chmod 644 $BLOCK_PLIST; plutil -lint -s $BLOCK_PLIST
rm -f $RUN.status; launchctl bootstrap system $BLOCK_PLIST
for i in $(seq 25); do [ -s $RUN.status ] && break; sleep 1; done
if [ ! -s $RUN.status ]; then echo "The firewall helper did not answer. Try: sudo bash admin-step.sh"; exit 1; fi
case "$(cut -d' ' -f2- $RUN.status)" in ok) echo "Website tracking and disconnecting are ready." ;; *) echo "Website tracking is on, but disconnecting is not: $(cut -d' ' -f2- $RUN.status)" ;; esac
if [ -n "$LID" ]; then
  cat > "$AWAKE_HELPER" <<'H'
#!/bin/sh
# Keeps the Mac awake with its lid closed. $1 = file that says "on <time>", $2 = its owner.
# Only on mains power, and only while the monitor keeps that time fresh: if it stops, normal sleep comes back.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
ANSWER=/var/run/home-internet-monitor.awake
MARK=/var/db/home-internet-monitor.awake
LINE=$(sudo -n -u "#$2" head -c 40 "$1" 2>/dev/null | head -1)  # read with the user's rights, not root's
STATE=off
if echo "$LINE" | grep -Eq '^on 1[0-9]{9}$'; then
  AGE=$(( $(date +%s) - ${LINE#on } ))
  if [ "$AGE" -lt 200 ] && [ "$AGE" -gt -200 ]; then
    if pmset -g batt | grep -q "'AC Power'"; then STATE=on; else STATE=battery; fi
  fi
fi
if [ $STATE = on ]; then
  # If sleep was already off, someone else chose that: leave it, and never turn it back on for them.
  if [ ! -e $MARK ] && ! pmset -g | grep -Eq 'SleepDisabled[[:space:]]+1'; then touch $MARK; pmset -a disablesleep 1; fi
elif [ -e $MARK ]; then
  pmset -a disablesleep 0; rm -f $MARK
  # Unplugged with the lid closed: sleep now rather than get warm in a bag.
  if [ $STATE = battery ] && ioreg -r -k AppleClamshellState -d 1 | grep -q '"AppleClamshellState" = Yes'; then pmset sleepnow; fi
fi
echo $STATE > $ANSWER.new; chmod 644 $ANSWER.new; mv $ANSWER.new $ANSWER
H
  chown root:wheel "$AWAKE_HELPER"; chmod 755 "$AWAKE_HELPER"
  cat > $AWAKE_PLIST <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$AWAKE</string>
<key>ProgramArguments</key><array><string>$AWAKE_HELPER</string><string>${LIST%blocked.txt}awake.txt</string><string>$SUDO_UID</string></array>
<key>RunAtLoad</key><true/><key>StartInterval</key><integer>30</integer><key>WatchPaths</key><array><string>${LIST%blocked.txt}awake.txt</string></array>
<key>ThrottleInterval</key><integer>2</integer>
</dict></plist>
P
  chown root:wheel $AWAKE_PLIST; chmod 644 $AWAKE_PLIST; plutil -lint -s $AWAKE_PLIST; launchctl bootstrap system $AWAKE_PLIST
  echo "Running with the lid closed is ready. Switch it on in the dashboard under Settings."
else lid_off; fi
if [ -n "$HOME_ROUTER" ]; then
  case "$(cat $RUN.devices 2>/dev/null)" in on) echo "Recording other devices is on. Choose Devices on the dashboard to see what to set on each one." ;; *) echo "Recording other devices is not on: $(cut -d' ' -f2- $RUN.devices 2>/dev/null)" ;; esac
fi
echo "Dashboard: http://127.0.0.1:8377"
