import csv
import pathlib
import struct
import sys
import pytest

if sys.platform != "win32":
    pytest.skip("Windows only", allow_module_level=True)
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "agent"))
import activity
import kernel_scan
import usage_store
import winproc

ME, OTHER = bytes([10, 0, 0, 2]), bytes([9, 9, 9, 9])

def ipv4(source, target, sport, dport, protocol=6, fragment=0):
    return (b"\0" * 12 + b"\x08\x00" + struct.pack(">BBHHHBBH", 0x45, 0, 40, 0, fragment, 64,
            protocol, 0) + source + target + struct.pack(">HH", sport, dport))

def test_packet_direction_and_port():
    key = activity.packet_key
    assert key(ipv4(ME, OTHER, 5000, 443), 1, {ME}) == (6, 5000, False)
    assert key(ipv4(OTHER, ME, 443, 5000), 1, {ME}) == (6, 5000, True)
    assert key(ipv4(OTHER, ME, 443, 5000, fragment=7), 1, {ME}) == (0, 0, True)
    assert key(ipv4(OTHER, ME, 443, 5000)[14:], 12, {ME}) == (6, 5000, True)
    me6 = b"\x20" + b"\0" * 15
    six = b"\0" * 12 + b"\x86\xdd\x60" + b"\0" * 5 + b"\x11\x40" + me6 + b"\x21" * 16
    assert key(six + struct.pack(">HH", 6000, 443), 1, {me6}) == (17, 6000, False)
    for cut in range(38):       # truncated packets must not stop the count
        key(ipv4(ME, OTHER, 1, 2)[:cut], 1, {ME})

def proc(name, cpu, ram=100, io=0, created=1):
    return {"name": name, "cpu": cpu, "ram": ram, "io": io, "created": created}

def test_recorder_counts_only_what_is_new():
    r = activity.Recorder(cores=2)
    r.step("2027-01-01", 2, {1: proc("a.exe", 50)}, {}, {})
    now = {1: proc("a.exe", 51), 2: proc("a.exe", 0.5), 3: proc("b.exe", 0)}
    rows = r.step("2027-01-01", 2, now, {(6, 80): 3}, {(6, 80, True): 1000, (6, 9, False): 7})
    assert rows[0]["cpu"] == 25             # 1 s of 2 s, on one of two cores
    usage, recorded = r.take()
    a, b = usage["2027-01-01", "a.exe"], usage["2027-01-01", "b.exe"]
    assert a["cpu"] == 1.5 and a["ram_peak"] == 200 and b["net_in"] == 1000
    assert usage["2027-01-01", activity.UNKNOWN]["net_out"] == 7
    assert recorded["2027-01-01"] == 4
    # a reused pid is a new process: its total is not compared with the old one
    r.step("2027-01-01", 2, {1: proc("c.exe", 3, created=9)}, {}, {})
    assert r.take()[0]["2027-01-01", "c.exe"]["cpu"] == 3

def test_traffic_of_a_program_that_already_ended():
    r = activity.Recorder(1)
    r.step("d", 2, {}, {}, {})
    r.watch({(6, 80): 7}, lambda pid: r"C:\x\curl.exe")
    r.step("d", 2, {}, {}, {(6, 80, True): 500})
    assert r.take()[0]["d", "curl.exe"]["net_in"] == 500

def test_screen_time_needs_a_person():
    r = activity.Recorder(1)
    r.names = {1: "a.exe", 2: "LockApp.exe"}
    for pid, idle in ((1, 0), (1, 9999), (2, 0), (None, 0)):
        r.look("d", 1, pid, idle)
    assert {k: v["screen"] for k, v in r.take()[0].items()} == {("d", "a.exe"): 1}

def test_daily_and_monthly_reports(tmp_path):
    con = usage_store.connect(tmp_path / "x" / "a.db")
    for day, peak in (("2027-01-01", 5), ("2027-01-02", 9), ("2027-01-02", 7), ("2027-02-01", 1)):
        usage_store.add(con, {(day, "a.exe"): {"screen": 10, "ram_peak": peak, "ram_time": 40,
                                               "run_time": 10, "net_in": 3, "net_out": 4}},
                        {day: 60})
    assert usage_store.periods(con, True) == ["2027-02", "2027-01"]
    recorded, (row,) = usage_store.report(con, "2027-01")
    assert recorded == 180 and row["screen"] == 30 and row["ram_peak"] == 9
    assert row["ram"] == 4 and row["traffic"] == 21
    assert usage_store.report(con, "2027-01-01")[1][0]["screen"] == 10
    con.close()

def test_windows_calls_answer():
    import os
    everyone = winproc.processes()
    assert everyone[os.getpid()]["ram"] > 1e6 and everyone[4]["name"] == "System"
    assert winproc.image_path(os.getpid()).lower().endswith(".exe")
    assert winproc.ports() and winproc.idle_seconds() >= 0

def test_kernel_lists():
    facts = {"services": {"nv.sys": "Graphics"}, "drivers": [
        {"path": r"C:\nv.sys", "found": True, "company": "NVIDIA Corporation",
         "signature": "NotSigned", "windows": False},
        {"path": r"C:\gone.sys", "found": False, "company": "", "signature": "", "windows": False}],
        "programs": [{"path": "p", "company": "Nvidia Corp."}]}
    people = [{"pid": 4, "name": "System", "path": "", "load": None},
              {"pid": 8, "name": "nv.exe", "path": "p", "load": True},
              {"pid": 9, "name": "x.exe", "path": "", "load": None}]
    result = kernel_scan.combine([r"C:\nv.sys", r"C:\gone.sys", r"C:\dump_disk.sys"], people, facts)
    assert [d["signature"] for d in result["drivers"]] == ["NotSigned", "File not found",
                                                           "Memory only"]
    assert [d["third_party"] for d in result["drivers"]] == [True, True, False]
    assert [p["access"] for p in result["processes"]] == ["Kernel", "Can load drivers", "Unknown"]
    assert result["processes"][1]["drivers"] == ["nv.sys"]

def test_page(tmp_path):
    widgets = pytest.importorskip("PySide6.QtWidgets")
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "gui"))
    from processes import ProcessesPage
    app = widgets.QApplication.instance() or widgets.QApplication([])
    db = tmp_path / "a.db"
    con = usage_store.connect(db)
    usage_store.add(con, {("2027-01-01", "=evil.exe"): {"screen": 90, "cpu": 2}}, {"2027-01-01": 90})
    con.close()
    page = ProcessesPage(None, None, print, database=db)
    zero = {"cpu": 0, "io": 0, "net_in": 0, "net_out": 0}
    page.live.rows = [{"pid": 1, "name": "a", "ram": 5, **zero}, {"pid": 2, "name": "b", "ram": 9, **zero},
                      {"pid": 3, "name": "a", "ram": 6, **zero}]
    page.live.render_rows()
    assert page.live.tiles["ram"].full == "a" and page.live.grouped.item(0, 1).text() == "2"
    page.live.each.setChecked(True)
    assert page.live.single.rowCount() == 3
    page.reports.kind.setCurrentIndex(1)
    page.reports.refresh()
    assert page.reports.period.currentText() == "2027-01"
    assert page.reports.tiles["screen"].full == "=evil.exe"
    page.reports.export(str(tmp_path / "r.csv"))
    with open(tmp_path / "r.csv", encoding="utf-8-sig") as f:
        assert list(csv.reader(f))[1][:3] == ["2027-01", "'=evil.exe", "90"]
