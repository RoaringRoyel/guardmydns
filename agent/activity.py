"""Records what each program uses: CPU, RAM, disk and device I/O, traffic, screen time.

Started by the app. Prints one JSON line every two seconds for the live view and adds
to data/activity.db every ten. Stops when its standard input closes, so it can never
outlive the app. Only program names and totals are stored: no window titles, no
addresses and no packet contents."""
import argparse
import ctypes
import json
import pathlib
import socket
import struct
import sys
import threading
import time
from collections import Counter, defaultdict

import usage_store
import winproc

IDLE_LIMIT = 600        # no key or mouse for this long: nobody is at the screen
UNKNOWN = "(unidentified)"
LOCK_SCREEN = {"lockapp.exe", "logonui.exe"}

def packet_key(data, link, local):
    """(protocol, local port, is incoming) of a packet; protocol 0 if there is no port."""
    if link == 1:                                   # Ethernet
        at, kind = 14, data[12:14]
        if kind == b"\x81\x00":
            at, kind = 18, data[16:18]
        if kind not in (b"\x08\x00", b"\x86\xdd"):
            return None
    else:
        at = 4 if link == 0 else 0
    if len(data) < at + 20:
        return None
    version = data[at] >> 4
    if version == 4:
        source, protocol = data[at + 12:at + 16], data[at + 9]
        fragment = struct.unpack_from(">H", data, at + 6)[0] & 0x1FFF
        ports = at + (data[at] & 15) * 4
    elif version == 6 and len(data) >= at + 40:
        source, protocol, fragment, ports = data[at + 8:at + 24], data[at + 6], 0, at + 40
    else:
        return None
    incoming = source not in local
    if protocol not in (6, 17) or fragment or len(data) < ports + 4:
        return 0, 0, incoming
    return protocol, struct.unpack_from(">H", data, ports + (2 if incoming else 0))[0], incoming

def local_addresses():
    found = set()
    for family, *_, address in socket.getaddrinfo(socket.gethostname(), None):
        if family in (socket.AF_INET, socket.AF_INET6):
            found.add(socket.inet_pton(family, address[0].split("%")[0]))
    return found

class Traffic(threading.Thread):
    """Adds up packet sizes by local port. Reads only the headers of each packet."""
    def __init__(self):
        super().__init__(daemon=True)
        self.lock, self.bytes, self.problem = threading.Lock(), Counter(), "Starting"

    def take(self):
        with self.lock:
            counted, self.bytes = self.bytes, Counter()
        return counted

    def run(self):
        try:
            lib = winproc.load_npcap()
        except OSError:
            self.problem = "Traffic is not counted: Npcap is not installed."
            return
        while True:
            try:
                self.listen(lib)
            except OSError as exc:
                self.problem = f"Traffic is not counted: {exc}"
            time.sleep(5)

    def listen(self, lib):
        device = winproc.internet_device()
        if not device:
            raise OSError("no internet connection")
        error = ctypes.create_string_buffer(256)
        handle = lib.pcap_open_live(device.encode(), 128, 0, 200, error)
        if not handle:
            raise OSError(error.value.decode(errors="replace") or "the adapter did not open")
        try:
            lib.pcap_setbuff(handle, 16 << 20)
            link, local = lib.pcap_datalink(handle), local_addresses()
            header, data = ctypes.c_void_p(), ctypes.c_void_p()
            self.problem, check = "", time.monotonic() + 10
            while True:
                result = lib.pcap_next_ex(handle, ctypes.byref(header), ctypes.byref(data))
                if result < 0:
                    raise OSError("the adapter was disconnected")
                if result:
                    kept, size = struct.unpack("<8xII", ctypes.string_at(header, 16))
                    key = packet_key(ctypes.string_at(data, kept), link, local)
                    if key:
                        with self.lock:
                            self.bytes[key] += size
                if time.monotonic() > check:        # Wi-Fi to cable, VPN, new address
                    if winproc.internet_device() != device:
                        return
                    local, check = local_addresses(), time.monotonic() + 10
        finally:
            lib.pcap_close(handle)

class Recorder:
    """Turns readings into usage since the previous reading."""
    def __init__(self, cores):
        self.cores, self.before, self.owners, self.names = cores, None, {}, {}
        self.usage, self.recorded = defaultdict(Counter), Counter()

    def step(self, day, seconds, processes, owners, traffic):
        """Returns the live rows, one per process."""
        if self.before is None:
            self.before = processes
        self.names.update((p, v["name"]) for p, v in processes.items())
        self.owners.update(owners)      # keep ports that have just closed
        net = defaultdict(lambda: [0, 0])
        for (protocol, port, incoming), size in traffic.items():
            pid = self.owners.get((protocol, port))
            net[pid if pid in self.names else None][0 if incoming else 1] += size
        self.owners = dict(owners)
        rows, ram = [], Counter()
        for pid, now in processes.items():
            old = self.before.get(pid)
            if not old or old["created"] != now["created"]:
                old = {"cpu": 0, "io": 0}
            cpu, io = max(now["cpu"] - old["cpu"], 0), max(now["io"] - old["io"], 0)
            into, out = net.pop(pid, (0, 0))
            total = self.usage[day, now["name"]]
            total.update(cpu=cpu, io=io, net_in=into, net_out=out)
            ram[now["name"]] += now["ram"]
            rows.append({"pid": pid, "name": now["name"], "ram": now["ram"],
                         "cpu": 100 * cpu / seconds / self.cores,
                         "io": io / seconds, "net_in": into / seconds, "net_out": out / seconds})
        for pid, (into, out) in net.items():    # closed programs, and traffic without an owner
            name = self.names.get(pid, UNKNOWN)
            self.usage[day, name].update(net_in=into, net_out=out)
            rows.append({"pid": None, "name": name, "ram": 0, "cpu": 0, "io": 0,
                         "net_in": into / seconds, "net_out": out / seconds})
        for name, size in ram.items():
            total = self.usage[day, name]
            total.update(ram_time=size * seconds, run_time=seconds)
            total["ram_peak"] = max(total["ram_peak"], size)
        self.recorded[day] += seconds
        self.before = processes
        self.names = {p: v["name"] for p, v in processes.items()}
        return rows

    def watch(self, owners, path_of):
        """Between steps: remember ports and programs that may be gone by the next one."""
        self.owners.update(owners)
        for pid in set(owners.values()) - self.names.keys():
            path = path_of(pid)
            if path:
                self.names[pid] = path.rsplit("\\", 1)[-1]

    def look(self, day, seconds, pid, idle):
        """Count screen time for the program in front."""
        name = self.names.get(pid)
        if name and idle < IDLE_LIMIT and name.lower() not in LOCK_SCREEN:
            self.usage[day, name]["screen"] += seconds

    def take(self):
        result = self.usage, self.recorded
        self.usage, self.recorded = defaultdict(Counter), Counter()
        return result

def main():
    import os
    default = pathlib.Path(__file__).resolve().parents[1] / "data" / "activity.db"
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(default))
    db = parser.parse_args().db
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW(None, False, "Local\\DNSGuardActivity")
    if ctypes.get_last_error() == 183:
        sys.exit("Activity is already being recorded by another DNSGuard window.")
    stop = threading.Event()
    threading.Thread(target=lambda: (sys.stdin.buffer.read(), stop.set()), daemon=True).start()

    con, traffic, recorder = usage_store.connect(db), Traffic(), Recorder(os.cpu_count() or 1)
    traffic.start()
    recorder.before = winproc.processes()
    recorder.names = {p: v["name"] for p, v in recorder.before.items()}
    last_look = last_step = last_save = time.monotonic()
    while not stop.wait(0.25):
        recorder.watch(winproc.ports(), winproc.image_path)
        now, day = time.monotonic(), time.strftime("%Y-%m-%d")
        if now - last_look < 0.95:
            continue
        if now - last_look < 5:         # a longer gap means the PC was asleep
            recorder.look(day, now - last_look, winproc.foreground_pid(recorder.names),
                          winproc.idle_seconds())
        last_look = now
        if now - last_step >= 1.9:
            if now - last_step < 10:
                rows = recorder.step(day, now - last_step, winproc.processes(),
                                     winproc.ports(), traffic.take())
                print(json.dumps({"rows": rows, "problem": traffic.problem}), flush=True)
            else:
                traffic.take()
                recorder.before = winproc.processes()
            last_step = now
        if now - last_save >= 10:
            usage_store.add(con, *recorder.take())
            last_save = now
    usage_store.add(con, *recorder.take())
    con.close()

if __name__ == "__main__":
    main()
