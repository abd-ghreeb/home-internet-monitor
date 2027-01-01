# SPDX-License-Identifier: GPL-3.0-or-later
"""Finds the devices on the home network. Their data use is recorded only when their traffic passes through this Mac."""
import ipaddress, re, socket, subprocess, threading, time
import urllib.request
from urllib.parse import urlsplit

NAT_PORTS = range(20000, 30000)  # the firewall helper sends other devices' traffic out on these; macOS itself uses 49152 and up


def run(*cmd, timeout=8):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def mac(text):
    """a:83:... -> 0a:83:..., or '' for broadcast, multicast and anything else"""
    p = text.lower().split(":")
    if len(p) != 6 or not all(re.fullmatch(r"[0-9a-f]{1,2}", x) for x in p) or int(p[0], 16) & 1:
        return ""
    return ":".join(x.zfill(2) for x in p)


def neighbours(text):
    """arp -an -> {ip: hardware address}"""
    return {ip: mac(hw) for ip, hw in re.findall(r"\(([\d.]+)\) at ([0-9a-fA-F:]+) on", text) if mac(hw)}


def network(ifconfig_text):
    """(own address, network) of a port, or None"""
    m = re.search(r"inet ([\d.]+) netmask 0x([0-9a-f]{8})", ifconfig_text)
    return m and (m[1], ipaddress.ip_network("%s/%s" % (m[1], ipaddress.ip_address(int(m[2], 16))), strict=False))


def gateway(iface):
    m = re.search(r"gateway: ([\d.]+)", run("/sbin/route", "-n", "get", "-ifscope", iface, "default"))
    return m[1] if m else ""


def knock(net, own):
    """One empty packet to each address makes macOS ask who is there. Nothing is sent beyond that question when nobody is."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for n, ip in enumerate(net.hosts()):
            try:
                if str(ip) != own: s.sendto(b"", (str(ip), 9))
            except OSError:
                pass
            if n % 64 == 63: time.sleep(.05)
    finally:
        s.close()


def own_name(ip):
    """The name a device gives itself: from the router's list, else by asking the device."""
    for server in ((), ("@224.0.0.251", "-p", "5353")):
        for line in run("/usr/bin/dig", "+short", "+time=1", "+tries=1", "-x", ip, *server).splitlines():
            if re.fullmatch(r"[^;\s]{1,250}\.", line):
                n = re.sub(r"\\(\d{3})", lambda m: chr(int(m[1])) if int(m[1]) < 128 else "", line.rstrip("."))
                return re.sub(r"\.(local|lan|home|localdomain|fritz\.box)$", "", n, flags=re.I).replace("-", " ")[:60]
    return ""


def router_model(ip):
    """Routers announce their model for home networks. Reads that announcement, from the router's own address only."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        s.sendto(b'M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:"ssdp:discover"\r\nMX:1\r\nST:upnp:rootdevice\r\n\r\n', ("239.255.255.250", 1900))
        end = time.time() + 2
        while time.time() < end:
            d, who = s.recvfrom(4000)
            u = re.search(rb"(?i)location:\s*(http://\S+)", d)
            if who[0] == ip and u and urlsplit(u[1].decode("ascii", "replace")).hostname == ip:
                with urllib.request.urlopen(u[1].decode("ascii", "replace"), timeout=3) as r:
                    m = re.search(rb"<modelName>([^<]{1,60})<", r.read(100000))
                return m[1].decode("utf-8", "replace").strip() if m else ""
    except (OSError, ValueError):
        pass
    finally:
        s.close()
    return ""


KINDS = ("phone", "tablet", "laptop", "computer", "tv", "game", "speaker", "printer", "camera", "watch", "home", "router")
_HINTS = (("phone", r"phone|pixel|galaxy s|android|oneplus|redmi|huawei p|oppo"), ("tablet", r"ipad|tablet|galaxy tab|kindle"),
          ("watch", r"watch"), ("tv", r"\btv\b|television|chromecast|roku|fire ?stick|bravia|webos|shield|receiver|projector"),
          ("game", r"playstation|\bps[345]\b|xbox|nintendo|switch|steam ?deck"), ("laptop", r"macbook|laptop|notebook|thinkpad"),
          ("speaker", r"homepod|echo|alexa|sonos|speaker|google home|nest (mini|audio|hub)"), ("printer", r"printer|epson|canon|brother|laserjet|officejet|deskjet"),
          ("camera", r"camera|\bcam\b|doorbell|\bring\b|arlo"), ("computer", r"imac|mac ?mini|mac ?studio|\bpc\b|desktop|windows|server|\bnas\b|synology"),
          ("home", r"bulb|light|plug|thermostat|vacuum|roomba|\bhue\b|tuya|shelly|esp[_ -]|tasmota|fridge|washer|\bac\b"))


def guess(*texts):
    """What a device probably is, from the names it has. '' when they say nothing."""
    text = " ".join(t for t in texts if t).lower()
    return next((k for k, r in _HINTS if re.search(r, text)), "")


class Devices:
    def __init__(self, store, answer_file):
        self.store, self.answer_file = store, answer_file
        self.ips = {}        # address -> hardware address
        self.state = {"on": False, "why": "", "ip": "", "router": "", "away": False, "scanned": 0, "mask": ""}
        self.busy = threading.Lock()
        self.looked = 0

    def check_recording(self):
        """Is the firewall helper passing other devices' traffic through this Mac?"""
        try:
            word, _, rest = open(self.answer_file).read().strip().partition(" ")
        except OSError:
            word, rest = "", ""
        self.state.update(on=word == "on", why=rest if word == "problem" else "")

    def scan(self, iface):
        if not self.busy.acquire(blocking=False):
            return
        try:
            here, gw = network(run("/sbin/ifconfig", iface)), gateway(iface)
            if not here or not gw:
                return
            own, net = here
            run("/sbin/ping", "-n", "-c", "1", "-t", "1", gw)
            gw_mac = neighbours(run("/usr/sbin/arp", "-an", "-i", iface)).get(gw)
            if not gw_mac:
                return
            home = self.store.settings().get("home")
            if not home:
                self.store.set("home", gw_mac); home = gw_mac
            self.state.update(ip=own, router=gw, away=home != gw_mac, mask=str(net.netmask))
            if home != gw_mac:
                self.ips = {}
                return  # a cafe or office: not ours to look around in
            if net.num_addresses <= 1024:
                knock(net, own); time.sleep(1.5)
            self.ips = {ip: hw for ip, hw in neighbours(run("/usr/sbin/arp", "-an", "-i", iface)).items() if ip != own}
            now = int(time.time())
            known = {r[0]: r[1] for r in self.store.q("SELECT id,host FROM device")}
            for ip, hw in self.ips.items():
                host = known.get(hw) or (router_model(ip) if ip == gw else "") or own_name(ip)
                self.store.q("""INSERT INTO device(id,ip,host,name,first,last) VALUES(?,?,?,'',?,?) ON CONFLICT(id) DO UPDATE
                    SET ip=excluded.ip, host=excluded.host, last=excluded.last""", (hw, ip, host, now, now))
            self.store.commit()
            self.state["scanned"] = time.time()
        finally:
            self.busy.release()

    def id_of(self, ip, iface):
        if ip not in self.ips and time.time() - self.looked > 10:
            self.looked = time.time()
            self.ips.update(neighbours(run("/usr/sbin/arp", "-an", "-i", iface)))
        return self.ips.get(ip)

    def names(self):
        return {i: n or h or "Device at " + ip for i, n, h, ip in self.store.q("SELECT id,name,host,ip FROM device")}
