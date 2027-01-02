#!/usr/bin/env python3
"""The acceptance kit itself: its readers and its verdicts, without any equipment."""
import importlib.util
import json
import pathlib
import struct
import tempfile
import unittest

PATH = pathlib.Path(__file__).resolve().parents[2] / "scripts/accept/accept.py"
spec = importlib.util.spec_from_file_location("accept", PATH)
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)

IW = """BSS 02:00:00:00:00:01(on wlan0) -- associated
\tlast seen: 120 ms ago
\tfreq: 5300.0
\tsignal: -52.00 dBm
\tSSID: Nha rieng
BSS 02:00:00:00:00:02(on wlan0)
\tlast seen: 400 ms ago
\tfreq: 2462
\tsignal: -61.00 dBm
\tSSID: Quan cafe
"""
APP = """Scanning...
* 02:00:00:00:00:01   -50 dBm  ch  60    5 GHz  Nha rieng
  02:00:00:00:00:02   -62 dBm  ch  11  2.4 GHz  Quan cafe
2 access points, new scan; * = connected
"""
SECRET = b"\x01\x02\x03\x04\x05\x06\x07\x08"


def pcap(frames, link=1):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for frame in frames:
        out += struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    return out


def ping(sequence, payload=b"", tag=b""):
    ip = bytes([0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2])
    return bytes(12) + tag + b"\x08\x00" + ip + struct.pack(">BBHHH", 8, 0, 0, 7, sequence) + payload


def tlv(kind, value):
    return struct.pack(">H", kind << 9 | len(value)) + value


def lldp(port=b"Gi0/5", name=b"sw1", source=b"\x02\x00\x00\x00\x00\x09"):
    return (bytes.fromhex("0180c200000e") + source + b"\x88\xcc" + tlv(1, b"\x04" + source) + tlv(2, b"\x05" + port)
            + tlv(3, b"\x00\x78") + tlv(4, b"Cong 5") + tlv(5, name) + tlv(0, b"") + bytes(20))


class AcceptCases(unittest.TestCase):
    def outcome(self, function, *arguments):
        with self.assertRaises(kit.Outcome) as caught:
            function(*arguments)
        return caught.exception.status, caught.exception.summary

    def status(self, function, *arguments):
        return self.outcome(function, *arguments)[0]

    def test_channels(self):
        for mhz, channel in {2412: 1, 2484: 14, 5300: 60, 5955: 1, 5935: 2, 900: 0}.items():
            self.assertEqual(kit.channel_of(mhz), channel)

    def test_wifi(self):
        app, reference = kit.app_networks(APP), kit.iw_networks(IW)
        self.assertEqual(len(app), 2)
        self.assertEqual(reference["02:00:00:00:00:01"]["channel"], 60)
        self.assertEqual(self.status(kit.compare_wifi, app, reference), kit.PASS)
        wrong = {k: dict(v, channel=3) for k, v in app.items()}
        self.assertEqual(self.status(kit.compare_wifi, wrong, reference), kit.FAIL)
        unlinked = {k: dict(v, connected=False) for k, v in app.items()}
        self.assertEqual(self.status(kit.compare_wifi, unlinked, reference), kit.FAIL)
        self.assertEqual(self.status(kit.compare_wifi, {}, reference), kit.FAIL)
        self.assertEqual(self.status(kit.compare_wifi, {}, {}), kit.SKIP)

    def test_capture(self):
        full = pcap([ping(i, SECRET) for i in range(20)])
        cut = [ping(i) for i in range(20)]
        self.assertEqual(self.status(kit.compare_capture, pcap(cut), full, SECRET), kit.PASS)
        self.assertEqual(self.status(kit.compare_capture, pcap(cut[:10]), full, SECRET), kit.FAIL)
        self.assertEqual(self.status(kit.compare_capture, full, full, SECRET), kit.FAIL)  # kept the content
        self.assertEqual(self.status(kit.compare_capture, pcap(cut), pcap([]), SECRET), kit.SKIP)
        self.assertEqual(len(kit.echoes(*kit.pcap_frames(pcap([ping(1, tag=b"\x81\x00\x00\x05")])))), 1)
        self.assertEqual(len(kit.pcap_frames(pcap(cut)[:-3])[1]), 19)  # the last one is incomplete
        with self.assertRaises(ValueError):
            kit.pcap_frames(b"none")

    def test_cable(self):
        found = kit.lldp_neighbours(1, [lldp(), lldp(), b"\x00" * 60])
        self.assertEqual(found, [{"chassis": "02:00:00:00:00:09", "port": "Gi0/5", "port_name": "Cong 5",
                                  "name": "sw1"}])
        self.assertEqual(kit.lldp_neighbours(1, [lldp()], b"\x02\x00\x00\x00\x00\x09"), [])  # our own
        kit.lldp_neighbours(1, [lldp()[:cut] for cut in range(14, 60)])
        line = "pc [eth0] ---> sw1 [Gi0/5] 10.0.0.1  (lldp, ONE END ONLY)\n"
        self.assertEqual(self.status(kit.compare_cable, line, found, 0, ""), kit.REVIEW)
        self.assertEqual(self.status(kit.compare_cable, line, found, 0, "gi0/5"), kit.PASS)
        self.assertEqual(self.status(kit.compare_cable, line, found, 0, "Gi0/6"), kit.FAIL)
        self.assertEqual(self.status(kit.compare_cable, line.replace("sw1", "sw2"), found, 0, ""), kit.FAIL)
        self.assertEqual(self.status(kit.compare_cable, "No LLDP\n", found, 0, ""), kit.FAIL)
        self.assertEqual(self.status(kit.compare_cable, "No LLDP\n", [], 0, ""), kit.SKIP)

    def test_hub(self):
        text = ("OpManager: Asset inventory\n  12 devices, 3 open alerts\n"
                "Wazuh / Elastic: SIEM\n  Error: refused\n")
        self.assertEqual(kit.app_system(text, "OpManager"), (12, 3))
        self.assertEqual(kit.app_system(text, "Wazuh / Elastic"), "Error: refused")
        answer = {"hits": {"hits": [
            {"_source": {"agent": {"name": "a"}, "rule": {"description": "x", "groups": ["sca"]}}},
            {"_source": {"agent": {"name": "a"}, "rule": {"description": "y", "groups": ["sca"]}}},
            {"_source": {"agent": {"name": "a"}, "rule": {"description": "z"}, "data": {"srcip": "10.0.0.9"}}}]}}
        self.assertEqual(len(kit.wazuh_expected(answer)), 2)

    def test_shape_holds_no_values(self):
        text = json.dumps(kit.shape({"rows": [{"name": "router-bi-mat", "n": 5}], "key": "abc"}))
        self.assertNotIn("bi-mat", text)
        self.assertNotIn("abc", text)
        self.assertIn('"name": "str"', text)

    def test_soak(self):
        steady = [(i * 10, 50000, 20) for i in range(50)]
        self.assertEqual(self.status(kit.judge_soak, steady, 0, 500), kit.PASS)
        self.assertEqual(self.status(kit.judge_soak, steady, 0, 10), kit.REVIEW)
        self.assertEqual(self.status(kit.judge_soak, steady, 2, 500), kit.FAIL)
        leak = [(i * 10, 50000 + i * 2000, 20) for i in range(50)]
        self.assertEqual(self.status(kit.judge_soak, leak, 0, 500), kit.FAIL)
        files = [(i * 10, 50000, 20 + i) for i in range(50)]
        self.assertEqual(self.status(kit.judge_soak, files, 0, 500), kit.FAIL)
        self.assertEqual(self.status(kit.judge_soak, steady[:2], 0, 500), kit.FAIL)

    def test_redaction(self):
        clean = kit.Redactor(["matkhau", "may-cua-toi"]).clean
        text = clean(kit.hide_names(APP + IW) + " matkhau may-cua-toi 192.168.1.5 8.8.8.8 2001:db8::1 8.8.8.8")
        for secret in ("Nha rieng", "Quan cafe", "matkhau", "may-cua-toi", "8.8.8.8", "00:00:01", "2001:db8"):
            self.assertNotIn(secret, text)
        self.assertIn("192.168.1.5", text)
        self.assertEqual(text.count("<ip-ngoài-1>"), 2)
        self.assertIn("02:00:00:xx:xx:01", text)
        self.assertIn("-50 dBm  ch  60", text)  # the measurements stay

    def test_verdict(self):
        everything = {name: {"status": kit.PASS, "production": True} for name in [*kit.REQUIRED, *kit.EQUIPMENT]}
        self.assertTrue(kit.verdict(everything, [])[0])
        self.assertFalse(kit.verdict({}, [])[0])
        everything["app"]["production"] = False  # a build folder is never "Stable"
        self.assertFalse(kit.verdict(everything, [])[0])
        some = {name: {"status": kit.PASS, "production": True} for name in kit.REQUIRED}
        self.assertFalse(kit.verdict(some, [])[0])
        self.assertTrue(kit.verdict(some, list(kit.EQUIPMENT))[0])
        del some["wifi"]
        self.assertFalse(kit.verdict(some, [*kit.EQUIPMENT, "wifi"])[0])  # Wi-Fi cannot be left out

    def test_service_rights(self):
        status = ("Name:\teye_horus\nUid:\t61986\t61986\t61986\t61986\nCapEff:\t0000000000002000\n"
                  "CapBnd:\t0000000000002000\nNoNewPrivs:\t1\nSeccomp:\t2\n")
        self.assertEqual(kit.service_rights(status), ("", False))
        self.assertEqual(kit.service_rights(status.replace("2000", "3000")), ("", True))
        for bad in (status.replace("61986\t61986\n", "61986\t0\n"), status.replace("2000", "202000"),
                    status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"), status.replace("Seccomp:\t2", "Seccomp:\t0")):
            self.assertTrue(kit.service_rights(bad)[0])

    def test_results_of_this_build_only(self):
        with tempfile.TemporaryDirectory() as folder:
            for number, (app, status) in enumerate([("new", kit.PASS), ("new", kit.SKIP), ("old", kit.FAIL)]):
                place = pathlib.Path(folder) / f"{number}-wifi"
                place.mkdir()
                (place / "ket-qua.json").write_text(json.dumps({"test": "wifi", "app": app, "status": status}))
            results, older = kit.newest(folder, "new")
            self.assertEqual((results["wifi"]["status"], older), (kit.PASS, 1))
            (pathlib.Path(folder) / "9-wifi").mkdir()
            (pathlib.Path(folder) / "9-wifi/ket-qua.json").write_text(
                json.dumps({"test": "wifi", "app": "new", "status": kit.FAIL}))
            self.assertEqual(kit.newest(folder, "new")[0]["wifi"]["status"], kit.FAIL)  # a later failure counts


if __name__ == "__main__":
    unittest.main()
