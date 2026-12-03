# code.py -- Garmin Varia radar (eRTL615 / RTL515 family) -> serial monitor
# CircuitPython on an ESP32 with native BLE (ESP32, -S3, -C3, -C6; NOT -S2).
# No libraries needed: uses the built-in _bleio module directly.
#
# What it does:
#   1. Scans for the radar (by name prefix, by advertised radar service UUID,
#      or by a fixed address you set below).
#   2. Connects, discovers services, and (optionally) dumps everything it finds.
#   3. Subscribes to every NOTIFY characteristic in the 6A4E3200 radar service.
#   4. Prints raw packets plus a decode using the reverse-engineered format:
#        byte 0           : header (meaning not fully known; printed in hex/bin)
#        then per vehicle : [threat id, distance (m), speed (km/h)]
#      Also computes a closing speed from successive distances as a sanity
#      check on the speed byte.
#   5. Reconnects automatically if the link drops.

import time
import _bleio

try:
    import board
    import displayio
    import terminalio
except ImportError:
    board = None

# ----------------------------------------------------------------- settings --
NAME_PREFIXES = ("RTL", "eRTL", "ERTL", "Varia", "RearVue")
TARGET_ADDRESS = None      # e.g. "D4:1A:2B:3C:4D:5E" once you know it (skips name matching)
SCAN_SECONDS = 15
MIN_RSSI = -95
PAIR = False               # set True if the radar refuses to send notifications unpaired
DUMP_ALL_SERVICES = True   # print every service/characteristic on connect (first-contact info)
PRINT_RAW = True           # print raw hex of every notification
LIST_SCAN_DEVICES = True   # print every named device seen while scanning

# Screen (uses board.DISPLAY if the board has one, e.g. M5StickC Plus)
USE_DISPLAY = True
CLOSE_M = 20               # nearest car closer than this -> red
FAST_KMH = 50              # or radar speed above this -> red

RADAR_SERVICE = _bleio.UUID("6A4E3200-667B-11E3-949A-0800200C9A66")
# Characteristics that carry vehicle data. 3203 is the known one; 3204 is
# reported on some models/firmware, so both are decoded the same way.
RADAR_DATA_CHARS = (
    _bleio.UUID("6A4E3203-667B-11E3-949A-0800200C9A66"),
    _bleio.UUID("6A4E3204-667B-11E3-949A-0800200C9A66"),
)
# -----------------------------------------------------------------------------

CHR = _bleio.Characteristic


def now_ms():
    return time.monotonic_ns() // 1_000_000


def fmt_addr(address):
    return ":".join("{:02X}".format(b) for b in reversed(address.address_bytes))


def hexs(data):
    return " ".join("{:02X}".format(b) for b in data)


def prop_str(p):
    names = []
    for bit, name in ((CHR.BROADCAST, "bcast"), (CHR.READ, "read"),
                      (CHR.WRITE, "write"), (CHR.WRITE_NO_RESPONSE, "write_nr"),
                      (CHR.NOTIFY, "notify"), (CHR.INDICATE, "indicate")):
        if p & bit:
            names.append(name)
    return ",".join(names) or "-"


def parse_adv(data):
    """Return (name, list of 128-bit service UUIDs as little-endian bytes)."""
    name = None
    uuids = []
    i = 0
    n = len(data)
    while i < n:
        length = data[i]
        if length == 0 or i + 1 + length > n:
            break
        ad_type = data[i + 1]
        value = data[i + 2:i + 1 + length]
        if ad_type in (0x08, 0x09):            # short / complete local name
            try:
                name = bytes(value).decode("utf-8")
            except Exception:
                name = repr(bytes(value))
        elif ad_type in (0x06, 0x07):          # incomplete / complete 128-bit UUID list
            for j in range(0, len(value) - 15, 16):
                uuids.append(bytes(value[j:j + 16]))
        i += 1 + length
    return name, uuids


def find_radar():
    print("Scanning {} s for radar...".format(SCAN_SECONDS))
    screen.show_status("SCANNING", GREY)
    radar_uuid_bytes = bytes(RADAR_SERVICE.uuid128)
    seen = {}
    found = None
    adapter = _bleio.adapter
    for entry in adapter.start_scan(timeout=SCAN_SECONDS, minimum_rssi=MIN_RSSI,
                                    active=True, buffer_size=1024):
        addr = fmt_addr(entry.address)
        name, uuids = parse_adv(entry.advertisement_bytes)
        info = seen.get(addr)
        if info is None:
            info = seen[addr] = {"name": None, "radar_svc": False, "printed": False}
        if name:
            info["name"] = name
        if radar_uuid_bytes in uuids:
            info["radar_svc"] = True

        if LIST_SCAN_DEVICES and info["name"] and not info["printed"]:
            info["printed"] = True
            print("  seen {}  rssi {:4d}  {}".format(addr, entry.rssi, info["name"]))

        if TARGET_ADDRESS:
            match = addr == TARGET_ADDRESS.upper()
        else:
            nm = info["name"] or ""
            match = info["radar_svc"] or any(nm.startswith(p) for p in NAME_PREFIXES)

        if match:
            print("-> radar candidate {} '{}' rssi {} (radar svc advertised: {})".format(
                addr, info["name"], entry.rssi, info["radar_svc"]))
            found = entry.address
            break
    adapter.stop_scan()
    return found


def subscribe(conn):
    """Discover services, optionally dump them, subscribe to radar notifications."""
    if DUMP_ALL_SERVICES:
        services = conn.discover_remote_services()
    else:
        services = conn.discover_remote_services((RADAR_SERVICE,))

    subs = []
    print("Discovered {} service(s)".format(len(services)))
    for svc in services:
        is_radar = svc.uuid == RADAR_SERVICE
        if DUMP_ALL_SERVICES or is_radar:
            print("  service {}{}".format(svc.uuid, "   <-- radar service" if is_radar else ""))
        for ch in svc.characteristics:
            if DUMP_ALL_SERVICES or is_radar:
                print("    char {}  [{}]".format(ch.uuid, prop_str(ch.properties)))
            if is_radar and (ch.properties & (CHR.NOTIFY | CHR.INDICATE)):
                notify = bool(ch.properties & CHR.NOTIFY)
                ch.set_cccd(notify=notify, indicate=not notify)
                pb = _bleio.PacketBuffer(ch, buffer_size=16)
                is_data = any(ch.uuid == u for u in RADAR_DATA_CHARS)
                subs.append({"uuid": ch.uuid, "pb": pb, "buf": None, "is_data": is_data})
                print("      subscribed ({})".format("vehicle data" if is_data else "raw only"))
    return subs


GREY, GREEN, YELLOW, RED, WHITE = 0x808080, 0x00FF00, 0xFFD000, 0xFF2020, 0xFFFFFF


class Screen:
    """Three text lines drawn with the built-in font; no libraries needed.
    status (small) / distance (huge) / speed (small)."""

    def __init__(self):
        self.ok = False
        if not USE_DISPLAY or board is None or not hasattr(board, "DISPLAY") or board.DISPLAY is None:
            print("(no display; serial output only)")
            return
        try:
            self.font = terminalio.FONT
            self.gw, self.gh = self.font.get_bounding_box()[:2]
            disp = board.DISPLAY
            root = displayio.Group()
            self.status = self._line(root, 10, 2, 4, 2)
            self.dist = self._line(root, 3, 6, 4, 26)
            self.unit = self._line(root, 1, 2, 4 + 3 * self.gw * 6 + 4, 26 + self.gh * 6 - self.gh * 2 - 4)
            self.speed = self._line(root, 10, 2, 4, 26 + self.gh * 6 + 4)
            disp.root_group = root
            self.ok = True
            self.show_status("START", GREY)
        except Exception as e:
            print("display init failed:", repr(e))

    def _line(self, root, nchars, scale, x, y):
        pal = displayio.Palette(2)
        pal[0] = 0
        pal.make_transparent(0)
        pal[1] = WHITE
        tg = displayio.TileGrid(self.font.bitmap, pixel_shader=pal, width=nchars, height=1,
                                tile_width=self.gw, tile_height=self.gh)
        grp = displayio.Group(scale=scale, x=x, y=y)
        grp.append(tg)
        root.append(grp)
        line = {"tg": tg, "pal": pal, "n": nchars, "text": None}
        self._set(line, "", WHITE)
        return line

    def _set(self, line, text, color):
        line["pal"][1] = color
        text = text[:line["n"]]
        if text == line["text"]:
            return
        line["text"] = text
        text = text + " " * (line["n"] - len(text))
        tg = line["tg"]
        for i, c in enumerate(text):
            g = self.font.get_glyph(ord(c)) or self.font.get_glyph(ord("?"))
            tg[i] = g.tile_index

    def show_status(self, text, color=GREY):
        if not self.ok:
            return
        self._set(self.status, text, color)
        self._set(self.dist, "", color)
        self._set(self.unit, "", color)
        self._set(self.speed, "", color)

    def show_clear(self):
        if not self.ok:
            return
        self._set(self.status, "CLEAR", GREEN)
        self._set(self.dist, "---", GREEN)
        self._set(self.unit, "", GREEN)
        self._set(self.speed, "", GREEN)

    def show_vehicle(self, count, dist, spd):
        if not self.ok:
            return
        color = RED if (dist < CLOSE_M or spd > FAST_KMH) else YELLOW
        self._set(self.status, "{} CAR{}".format(count, "" if count == 1 else "S"), color)
        self._set(self.dist, "{:3d}".format(dist), color)
        self._set(self.unit, "m", color)
        self._set(self.speed, "{} km/h".format(spd), color)


screen = Screen()
tracks = {}   # threat id -> (distance m, time ms)


def handle_radar(pkt, t_ms):
    n = len(pkt)
    if n == 0:
        print("[{:>9}] empty packet".format(t_ms))
        return
    hdr = pkt[0]
    nveh, leftover = divmod(n - 1, 3)
    line = "[{:>9}] hdr {:02X} ({:08b})  vehicles {}".format(t_ms, hdr, hdr, nveh)
    if leftover:
        line += "  !! length {} is not 1+3n (format differs?)".format(n)
    print(line)

    if nveh == 0:
        print("            clear")
        screen.show_clear()
    present = set()
    nearest = None
    for k in range(nveh):
        tid = pkt[1 + 3 * k]
        dist = pkt[2 + 3 * k]
        spd = pkt[3 + 3 * k]
        present.add(tid)
        if nearest is None or dist < nearest[0]:
            nearest = (dist, spd)
        est = ""
        prev = tracks.get(tid)
        if prev is not None:
            dt = (t_ms - prev[1]) / 1000
            if dt > 0.1:
                closing_kmh = (prev[0] - dist) / dt * 3.6
                est = "   ~{:5.1f} km/h from range".format(closing_kmh)
        if prev is None or prev[0] != dist:
            tracks[tid] = (dist, t_ms)
        print("            id {:3d}  {:3d} m  {:3d} km/h{}".format(tid, dist, spd, est))

    for tid in list(tracks):
        if tid not in present:
            del tracks[tid]
    if nearest is not None:
        screen.show_vehicle(nveh, nearest[0], nearest[1])


def run_connection(address):
    print("Connecting to {}...".format(fmt_addr(address)))
    screen.show_status("CONNECTING", GREY)
    conn = _bleio.adapter.connect(address, timeout=10)
    try:
        print("Connected.")
        if PAIR:
            print("Pairing...")
            conn.pair(bond=True)
            print("Paired.")
        subs = subscribe(conn)
        if not subs:
            print("No notifiable characteristics in the radar service -- nothing to listen to.")
            screen.show_status("NO DATA", RED)
            return
        print("Listening. (Ctrl-C to stop)\n")
        screen.show_status("CONNECTED", WHITE)
        last_rx = now_ms()
        warned = False
        while conn.connected:
            got = False
            for s in subs:
                pb = s["pb"]
                if s["buf"] is None:
                    s["buf"] = bytearray(pb.incoming_packet_length)
                buf = s["buf"]
                length = pb.readinto(buf)
                while length:
                    got = True
                    t = now_ms()
                    pkt = buf[:length]
                    if PRINT_RAW or not s["is_data"]:
                        print("raw {} : {}".format(s["uuid"], hexs(pkt)))
                    if s["is_data"]:
                        handle_radar(pkt, t)
                    length = pb.readinto(buf)
            if got:
                last_rx = now_ms()
                warned = False
            elif not warned and now_ms() - last_rx > 10_000:
                print("(no notifications for 10 s -- radar may need PAIR=True, or another "
                      "device (phone/head unit) may be holding the data connection)")
                warned = True
            time.sleep(0.005)
        print("Disconnected.")
        screen.show_status("LOST LINK", RED)
    finally:
        if conn.connected:
            conn.disconnect()


def main():
    _bleio.adapter.enabled = True
    print("BLE adapter address:", fmt_addr(_bleio.adapter.address))
    while True:
        try:
            address = find_radar()
            if address is None:
                print("Radar not found; retrying.\n")
                screen.show_status("NOT FOUND", GREY)
                continue
            tracks.clear()
            run_connection(address)
        except Exception as e:  # keep going on BLE errors; Ctrl-C still stops it
            print("Error:", repr(e))
            screen.show_status("ERROR", RED)
        time.sleep(2)


main()
