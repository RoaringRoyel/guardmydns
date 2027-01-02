"""The few Windows calls needed to watch processes. No administrator rights needed."""
import ctypes
import os
import socket
import struct
from ctypes import wintypes as w

ntdll = ctypes.WinDLL("ntdll")
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32")
iphlpapi = ctypes.WinDLL("iphlpapi")
kernel32.OpenProcess.restype = w.HANDLE
kernel32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
kernel32.CloseHandle.argtypes = [w.HANDLE]
kernel32.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR,
                                                ctypes.POINTER(w.DWORD)]
user32.GetForegroundWindow.restype = w.HWND
user32.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
WNDENUM = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
user32.EnumChildWindows.argtypes = [w.HWND, WNDENUM, w.LPARAM]

def system_information(kind):
    """Raw answer of NtQuerySystemInformation, and the buffer's address."""
    size, needed = 1 << 20, w.ULONG()
    while True:
        buffer = ctypes.create_string_buffer(size)
        status = ntdll.NtQuerySystemInformation(kind, buffer, size, ctypes.byref(needed))
        if status & 0xFFFFFFFF == 0xC0000004:       # buffer too small
            size = max(size * 2, needed.value + 65536)
            continue
        if status:
            raise OSError(f"NtQuerySystemInformation failed: {status & 0xFFFFFFFF:#x}")
        return buffer.raw, ctypes.addressof(buffer)

def processes():
    """Every process: {pid: {name, created, cpu (s), ram (private bytes), io (bytes)}}."""
    raw, address = system_information(5)
    found, at = {}, 0
    while True:
        step, = struct.unpack_from("<I", raw, at)
        ram, = struct.unpack_from("<q", raw, at + 8)
        created, user, kernel = struct.unpack_from("<3q", raw, at + 32)
        length, _, pointer = struct.unpack_from("<HH4xQ", raw, at + 56)
        pid, parent = struct.unpack_from("<QQ", raw, at + 80)
        io = sum(struct.unpack_from("<2q", raw, at + 232))
        name = ""
        if length:
            start = pointer - address
            name = raw[start:start + length].decode("utf-16-le", "replace")
        if pid:     # 0 is the idle process
            found[pid] = {"name": name or f"pid {pid}", "created": created, "parent": parent,
                          "cpu": (user + kernel) / 1e7, "ram": ram, "io": io}
        if not step:
            return found
        at += step

def ports():
    """Who owns each local port: {(protocol, port): pid}. 6 is TCP, 17 is UDP."""
    owners = {}
    # call, table class, protocol, family, row size, offsets of the port and the pid
    for call, kind, protocol, family, size, port_at, pid_at in (
            (iphlpapi.GetExtendedTcpTable, 5, 6, socket.AF_INET, 24, 8, 20),
            (iphlpapi.GetExtendedTcpTable, 5, 6, socket.AF_INET6, 56, 20, 52),
            (iphlpapi.GetExtendedUdpTable, 1, 17, socket.AF_INET, 12, 4, 8),
            (iphlpapi.GetExtendedUdpTable, 1, 17, socket.AF_INET6, 28, 20, 24)):
        length = w.DWORD(65536)
        for _ in range(5):
            buffer = ctypes.create_string_buffer(length.value)
            status = call(buffer, ctypes.byref(length), False, int(family), kind, 0)
            if status != 122:       # ERROR_INSUFFICIENT_BUFFER: length now has the need
                break
            length.value += 4096
        if status:
            continue
        raw = buffer.raw
        for i in range(struct.unpack_from("<I", raw)[0]):
            at = 4 + i * size
            port, = struct.unpack_from(">H", raw, at + port_at)
            pid, = struct.unpack_from("<I", raw, at + pid_at)
            if pid:                 # closed connections have no owner
                owners[protocol, port] = pid
    return owners

class LastInput(ctypes.Structure):
    _fields_ = [("size", w.UINT), ("tick", w.DWORD)]

def idle_seconds():
    info = LastInput(ctypes.sizeof(LastInput))
    if not user32.GetLastInputInfo(ctypes.byref(info)):
        return 0
    return ((kernel32.GetTickCount() - info.tick) & 0xFFFFFFFF) / 1000

def window_pid(window):
    pid = w.DWORD()
    user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
    return pid.value

def foreground_pid(names):
    """The process whose window is in front, or None. Names: {pid: program}."""
    window = user32.GetForegroundWindow()
    if not window:
        return None
    pid = window_pid(window)
    if names.get(pid, "").lower() == "applicationframehost.exe":
        inside = []                 # Store apps live in a child of this shared frame

        def visit(child, _):
            other = window_pid(child)
            if other != pid:
                inside.append(other)
                return False
            return True

        user32.EnumChildWindows(window, WNDENUM(visit), 0)
        pid = inside[0] if inside else pid
    return pid

def image_path(pid):
    handle = kernel32.OpenProcess(0x1000, False, pid)   # query limited information
    if not handle:
        return ""
    try:
        text, size = ctypes.create_unicode_buffer(1024), w.DWORD(1024)
        ok = kernel32.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size))
        return text.value if ok else ""
    finally:
        kernel32.CloseHandle(handle)

def internet_device():
    """Npcap's name for the adapter that leads to the internet, or None when offline."""
    index, luid, guid = w.DWORD(), ctypes.c_uint64(), (ctypes.c_ubyte * 16)()
    if iphlpapi.GetBestInterface(0x08080808, ctypes.byref(index)):   # sends nothing
        return None
    if (iphlpapi.ConvertInterfaceIndexToLuid(index, ctypes.byref(luid)) or
            iphlpapi.ConvertInterfaceLuidToGuid(ctypes.byref(luid), guid)):
        return None
    a, b, c = struct.unpack_from("<IHH", bytes(guid))
    rest = bytes(guid)[8:].hex().upper()
    return f"\\Device\\NPF_{{{a:08X}-{b:04X}-{c:04X}-{rest[:4]}-{rest[4:]}}}"

def load_npcap():
    folder = os.path.join(os.environ["SystemRoot"], "System32", "Npcap")
    if os.path.isdir(folder):
        os.add_dll_directory(folder)
        ctypes.WinDLL(os.path.join(folder, "Packet.dll"))
        lib = ctypes.CDLL(os.path.join(folder, "wpcap.dll"))
    else:
        lib = ctypes.CDLL("wpcap.dll")
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_char_p]
    for name in ("pcap_close", "pcap_datalink"):
        getattr(lib, name).argtypes = [ctypes.c_void_p]
    lib.pcap_setbuff.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
                                 ctypes.POINTER(ctypes.c_void_p)]
    return lib
