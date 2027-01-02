#!/usr/bin/env python3
"""Nghiệm thu Eye Horus trên thiết bị thật. / Acceptance of Eye Horus on real equipment.

Mỗi bài cho Eye Horus làm một việc thật, rồi đối chiếu với một công cụ độc lập. Không bài nào
quét hay tấn công máy khác: chỉ nghe, đọc, ping gateway, và thử đăng nhập sai vào chính máy này.
Kết luận Stable chỉ dành cho gói đã cài và dịch vụ eye-horus đang chạy, không dành cho bản trong
thư mục build. Hướng dẫn: docs/ACCEPTANCE_VI.md

Each test lets Eye Horus do one real thing and compares it with an independent program. Only
the Python standard library is used.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PASS, FAIL, SKIP, REVIEW = "ĐẠT", "LỖI", "BỎ QUA", "CẦN XEM"
SIEM_PORT = 5514
MARK = "EYE HORUS NGHIEM THU"
LONG_SOAK = 8 * 60
SERVICE, SERVICE_APP = "eye-horus.service", pathlib.Path("/usr/bin/eye_horus")
SERVICE_DATA = pathlib.Path("/var/lib/eye-horus")
NET_RAW, NET_ADMIN = 1 << 13, 1 << 12
# What "Stable" needs. The second group depends on what the user owns.
REQUIRED = {
    "app": "Chương trình chạy và tự kiểm tra",
    "service": "Dịch vụ ít quyền, tự phục hồi, giữ dữ liệu",
    "wifi": "Quét Wi-Fi bằng card thật",
    "capture": "Bắt gói trên card thật",
    "login": "Thấy đăng nhập sai thật trên máy này",
    "suricata": "Nhận cảnh báo từ Suricata thật",
    "soak": "Chạy liên tục ít nhất 8 giờ",
}
EQUIPMENT = {
    "cable": "Nhận ra cổng switch qua dây mạng",
    "snmp": "Đọc bảng láng giềng của switch",
    "wazuh": "Đọc cảnh báo từ Wazuh",
    "opmanager": "Đọc thiết bị từ OpManager",
}
SECRETS = ("NETMON_SNMP_COMMUNITY", "NETMON_SNMP_USER", "NETMON_SNMP_AUTH", "NETMON_SNMP_PRIV",
           "EYE_HORUS_OPMANAGER_KEY", "EYE_HORUS_ELASTIC_PASSWORD", "EYE_HORUS_ELASTIC_KEY",
           "EYE_HORUS_ELASTIC_USER")


class Outcome(Exception):
    """Ends a test with its verdict."""

    def __init__(self, status, summary, **measures):
        super().__init__(summary)
        self.status, self.summary, self.measures = status, summary, measures


def skip(text):
    raise Outcome(SKIP, text)


# --- Redaction: everything that is written passes here ---

class Redactor:
    MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
    IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
    IPV6 = re.compile(r"(?<![\w:])[23][0-9a-fA-F]{3}:(?:[0-9a-fA-F]{0,4}:){1,6}[0-9a-fA-F]{0,4}")
    LOCAL = re.compile(r"^(?:0|10|127|169\.254|192\.168|172\.(?:1[6-9]|2\d|3[01])|22[4-9]|2[3-5]\d)\.")

    def __init__(self, words=()):
        self.known = {}
        # Longest first, so that a name inside another one does not leave a rest.
        self.words = sorted({w for w in words if w and len(w) > 2}, key=len, reverse=True)

    def number(self, kind, value):
        group = self.known.setdefault(kind, {})
        return group.setdefault(value.lower(), len(group) + 1)

    def clean(self, text):
        for word in self.words:
            text = re.sub(r"(?<![A-Za-z0-9])" + re.escape(word) + r"(?![A-Za-z0-9])", "<ẩn>", text)
        text = self.MAC.sub(lambda m: f"{m[0][:8].lower()}:xx:xx:{self.number('mac', m[0]):02d}", text)
        text = self.IPV6.sub(lambda m: f"<ipv6-{self.number('ipv6', m[0])}>", text)
        return self.IPV4.sub(
            lambda m: m[0] if self.LOCAL.match(m[0]) else f"<ip-ngoài-{self.number('ip', m[0])}>", text)


def private_words():
    words = [os.environ.get(name, "") for name in SECRETS]
    words += [os.environ.get("SUDO_USER", ""), os.environ.get("USER", ""), socket.gethostname()]
    return [w for w in words if w not in ("root", "kali", "localhost")]


# --- Readers of other programs' output; they run nothing, so they can be tested ---

def channel_of(mhz):
    if mhz == 2484:
        return 14
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5
    if mhz == 5935:
        return 2
    if 5955 <= mhz <= 7115:
        return (mhz - 5950) // 5
    return (mhz - 5000) // 5 if 5160 <= mhz <= 5885 else 0


APP_AP = re.compile(r"^(\*| ) ([0-9a-f:]{17})\s+(?:(-?\d+) dBm|N/A)\s+ch\s+(\d+)\s+(?:[\d.]+ GHz|\?)", re.M)


def app_networks(text):
    return {m[2]: {"rssi": int(m[3]) if m[3] else None, "channel": int(m[4]), "connected": m[1] == "*"}
            for m in APP_AP.finditer(text)}


def iw_networks(text):
    out = {}
    for block in re.split(r"\n(?=BSS )", text):
        head = re.match(r"BSS ([0-9a-f:]{17})", block)
        freq = re.search(r"^\s+freq: (\d+)", block, re.M)
        if not head or not freq:
            continue
        signal_ = re.search(r"^\s+signal: (-?[\d.]+) dBm", block, re.M)
        seen = re.search(r"^\s+last seen: (\d+) ms ago", block, re.M)
        out[head[1]] = {"rssi": float(signal_[1]) if signal_ else None, "channel": channel_of(int(freq[1])),
                        "age": int(seen[1]) / 1000 if seen else 0.0, "connected": "-- associated" in block}
    return out


def hide_names(text):
    """Network names are left out of every log."""
    text = re.sub(r"(^(?:\*| ) [0-9a-f:]{17}\s+.*?(?:GHz|\?)\s\s).*$", r"\1<tên ẩn>", text, flags=re.M)
    return re.sub(r"((?:SSID|SSID List|ESSID|Mesh ID|Device name|UUID)\s*[:=]\s*).*$", r"\1<ẩn>", text, flags=re.M)


def compare_wifi(app, reference):
    fresh = {k: v for k, v in reference.items()
             if v["age"] < 15 and v["rssi"] is not None and v["rssi"] > -80}
    if not reference and not app:
        skip("Không có điểm phát Wi-Fi nào trong tầm")
    common = [k for k in app if k in reference]
    missed = [k for k in fresh if k not in app]
    wrong = [k for k in common if app[k]["channel"] != reference[k]["channel"]]
    gaps = [abs(app[k]["rssi"] - reference[k]["rssi"]) for k in common
            if app[k]["rssi"] is not None and reference[k]["rssi"] is not None]
    gap = round(statistics.median(gaps), 1) if gaps else None
    measures = {"eye_horus": len(app), "iw": len(reference), "trung_nhau": len(common),
                "bo_sot": len(missed), "sai_kenh": len(wrong), "lech_rssi_db": gap}
    linked = {k for k, v in reference.items() if v["connected"]}
    problems = []
    if not common:
        problems.append("không có điểm phát nào trùng với iw")
    if len(missed) > max(1, len(fresh) // 10):
        problems.append(f"bỏ sót {len(missed)} trên {len(fresh)} điểm phát mà iw thấy rõ")
    if wrong:
        problems.append(f"{len(wrong)} điểm phát sai kênh")
    if gap is not None and gap > 6:
        problems.append(f"RSSI lệch {gap} dB")
    if linked and not any(app.get(k, {}).get("connected") for k in linked):
        problems.append("không đánh dấu mạng đang kết nối")
    if problems:
        raise Outcome(FAIL, "; ".join(problems), **measures)
    raise Outcome(PASS, f"{len(common)} điểm phát trùng với iw, đúng kênh, RSSI lệch {gap} dB", **measures)


def pcap_frames(data):
    """Link type, then each captured frame, of a classic PCAP file."""
    magic = data[:4]
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
             b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
    if not order or len(data) < 24:
        raise ValueError("không phải file PCAP")
    link, at = struct.unpack(order + "I", data[20:24])[0] & 0xFFFF, 24
    frames = []
    while at + 16 <= len(data):
        size = struct.unpack(order + "I", data[at + 8:at + 12])[0]
        if at + 16 + size > len(data):
            break  # still being written when it was read
        frames.append(data[at + 16:at + 16 + size])
        at += 16 + size
    return link, frames


def ip_packets(link, frames):
    for frame in frames:
        start = {1: 14, 113: 16, 101: 0, 12: 0, 228: 0}.get(link)
        if start is None:
            raise ValueError(f"loại card {link} chưa hỗ trợ")
        if link in (1, 113):
            kind = frame[start - 2:start]
            if link == 1 and kind == b"\x81\x00":
                kind, start = frame[16:18], 18
            if kind != b"\x08\x00":
                continue
        if len(frame) >= start + 20 and frame[start] >> 4 == 4:
            yield frame[start:]


def echoes(link, frames):
    """Each ping and answer: source, destination, type, id, sequence."""
    out = set()
    for packet in ip_packets(link, frames):
        head = (packet[0] & 15) * 4
        icmp = packet[head:head + 8]
        if packet[9] == 1 and len(icmp) == 8 and icmp[0] in (0, 8):
            out.add((packet[12:16], packet[16:20], icmp[0], icmp[4:6], icmp[6:8]))
    return out


def compare_capture(app_bytes, reference_bytes, secret):
    ours, theirs = echoes(*pcap_frames(app_bytes)), echoes(*pcap_frames(reference_bytes))
    both = len(ours & theirs)
    measures = {"eye_horus": len(ours), "tcpdump": len(theirs), "trung_nhau": both}
    if not theirs:
        skip("tcpdump không thấy gói ping nào; kiểm tra card và gateway")
    if secret not in reference_bytes:
        skip("tcpdump không thấy nội dung mẫu, nên chưa kiểm được việc cắt nội dung")
    if secret in app_bytes:
        raise Outcome(FAIL, "File của Eye Horus còn chứa nội dung gói tin", **measures)
    if both < 0.95 * len(theirs):
        raise Outcome(FAIL, f"Eye Horus chỉ thấy {both} trên {len(theirs)} gói mà tcpdump thấy", **measures)
    raise Outcome(PASS, f"{both}/{len(theirs)} gói ping trùng với tcpdump; nội dung gói đã bị cắt", **measures)


def lldp_neighbours(link, frames, own=b""):
    """What others announce; own: address of this card, whose announcements are also on the cable."""
    out = []
    for frame in frames:
        if link != 1 or frame[12:14] != b"\x88\xcc" or frame[6:12] == own:
            continue
        at, item = 14, {"chassis": "", "port": "", "port_name": "", "name": ""}
        while at + 2 <= len(frame):
            head = struct.unpack(">H", frame[at:at + 2])[0]
            kind, size = head >> 9, head & 511
            value = frame[at + 2:at + 2 + size]
            at += 2 + size
            if kind == 0:
                break
            if kind in (1, 2) and value:
                mac = value[0] == (4 if kind == 1 else 3) and len(value) == 7
                item["chassis" if kind == 1 else "port"] = (
                    ":".join(f"{b:02x}" for b in value[1:]) if mac else value[1:].decode("utf-8", "replace"))
            elif kind in (4, 5):
                item["port_name" if kind == 4 else "name"] = value.decode("utf-8", "replace")
        if item not in out:
            out.append(item)
    return out


LINK = re.compile(r"^(.+?) \[(.*?)\] (?:<==>|--->) (.+?) \[(.*?)\]", re.M)


def compare_cable(text, neighbours, cdp, label):
    links = [(m[3], m[4]) for m in LINK.finditer(text)]
    measures = {"eye_horus": len(links), "lldp": len(neighbours), "cdp": cdp}
    if not neighbours and not cdp and not links:
        skip("Không nghe thấy LLDP hay CDP. Bật LLDP trên switch và cắm thẳng vào switch đó")
    if not links:
        raise Outcome(FAIL, "tcpdump thấy LLDP/CDP nhưng Eye Horus không nhận ra", **measures)
    for other in neighbours:
        if not any((name in (other["name"], other["chassis"])) and
                   any(x and (x in port or port in x) for x in (other["port"], other["port_name"]))
                   for name, port in links if port):
            raise Outcome(FAIL, "Tên switch hoặc cổng khác với gói LLDP trên dây", **measures)
    ports = ", ".join(port for _, port in links)
    if not label:
        raise Outcome(REVIEW, f"Eye Horus nói dây này cắm vào cổng {ports}. Xem nhãn trên switch, rồi chạy "
                      "lại với --label \"<cổng ghi trên switch>\"", **measures)
    if not any(label.lower() in port.lower() for _, port in links):
        raise Outcome(FAIL, f"Nhãn trên switch là {label}, Eye Horus nói {ports}", **measures)
    raise Outcome(PASS, f"Đúng cổng {label} như nhãn trên switch", **measures)


def app_system(text, title):
    """What --hub systems --en says about one system: (devices, alerts) or an error text."""
    block = re.search(r"^" + re.escape(title) + r": .*\n((?:  .*\n?)+)", text, re.M)
    if not block:
        return "không có trong kết quả"
    found = re.search(r"(\d+) devices, (\d+) open alerts", block[1])
    return (int(found[1]), int(found[2])) if found else block[1].strip()


def shape(value, depth=0):
    """The structure of an answer without any of its values, safe to send to a developer."""
    if isinstance(value, dict):
        return {k: shape(v, depth + 1) for k, v in list(value.items())[:60]} if depth < 6 else "object"
    if isinstance(value, list):
        return [shape(value[0], depth + 1), f"x{len(value)}"] if value else []
    return type(value).__name__


def wazuh_expected(answer):
    """Different alerts (device, rule, source) as Eye Horus should list them. Failed hardening
    checks (SCA) are not attacks: all of one device count once."""
    out = set()
    for hit in answer.get("hits", {}).get("hits", []):
        item = hit.get("_source", {})
        if "sca" in item.get("rule", {}).get("groups", []):
            out.add((item.get("agent", {}).get("name"), "SCA", None))
            continue
        data = item.get("data") if isinstance(item.get("data"), dict) else {}
        out.add((item.get("agent", {}).get("name"), item.get("rule", {}).get("description"),
                 data.get("srcip") or data.get("src_ip")))
    return out


def judge_soak(samples, failures, minutes):
    """samples: (seconds, memory in KB, open files)."""
    if len(samples) < 5:
        raise Outcome(FAIL, "Chương trình dừng quá sớm", mau=len(samples))
    warm = samples[len(samples) // 5:]
    third = max(1, len(warm) // 3)
    start = statistics.median(s[1] for s in warm[:third])
    end = statistics.median(s[1] for s in warm[-third:])
    files = warm[-1][2] - warm[0][2]
    measures = {"phut": round(minutes, 1), "ram_dau_mb": round(start / 1024, 1),
                "ram_cuoi_mb": round(end / 1024, 1), "file_mo_them": files, "loi_tra_loi": failures}
    if failures:
        raise Outcome(FAIL, f"{failures} lần giao diện không trả lời trong 5 giây", **measures)
    if end > start * 1.3 and end - start > 20 * 1024:
        raise Outcome(FAIL, "Bộ nhớ tăng dần, có thể bị rò rỉ", **measures)
    if files > 20:
        raise Outcome(FAIL, "Số file đang mở tăng dần", **measures)
    if minutes < LONG_SOAK:
        raise Outcome(REVIEW, f"Ổn định trong {minutes:.0f} phút; Stable cần {LONG_SOAK} phút", **measures)
    raise Outcome(PASS, f"Ổn định trong {minutes / 60:.1f} giờ", **measures)


def service_rights(status):
    """What the service may do, from /proc/<pid>/status: (problem or "", may change the network)."""
    value = {m[1]: m[2].split() for m in re.finditer(r"^(\w+):\s*(.*)$", status, re.M)}
    rights = int(value["CapEff"][0], 16) | int(value["CapBnd"][0], 16)
    problem = ""
    if "0" in value["Uid"]:
        problem = "Dịch vụ chạy bằng root"
    elif rights & ~(NET_RAW | NET_ADMIN):
        problem = f"Dịch vụ có quyền thừa (mã {rights:x})"
    elif value.get("NoNewPrivs") != ["1"] or value.get("Seccomp") != ["2"]:
        problem = "Dịch vụ không bị giới hạn lời gọi hệ thống hoặc có thể xin thêm quyền"
    return problem, bool(rights & NET_ADMIN)


def verdict(results, waived):
    """(stable, rows) from the newest result of each test. Only an installed package counts."""
    rows = []
    stable = all(r.get("production") for r in results.values() if r["status"] == PASS)
    for group, tests in (("bắt buộc", REQUIRED), ("theo thiết bị", EQUIPMENT)):
        for name, title in tests.items():
            status = results.get(name, {}).get("status", "CHƯA CHẠY")
            if status != PASS and name in waived and group != "bắt buộc":
                status = "KHÔNG CÓ THIẾT BỊ"
            elif status != PASS:
                stable = False
            rows.append((group, name, title, status, results.get(name, {}).get("summary", "")))
    return stable, rows


# --- Running things ---

class Bench:
    def __init__(self, args):
        self.args = args
        self.out = pathlib.Path(args.out).resolve()
        self.app = find_app(args.app)
        self.redactor = Redactor(private_words())
        self.temp = pathlib.Path(tempfile.mkdtemp(prefix="eye-horus-nghiem-thu-"))
        self.logs, self.children = {}, []
        self.production = installed(self.app)

    def log(self, name, text):
        self.logs[name] = self.logs.get(name, "") + self.redactor.clean(hide_names(text))

    def run(self, command, timeout=60, env=None, quiet=False):
        """Exit code and output. A missing program ends the test as skipped."""
        try:
            done = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=timeout, env=env, check=False, stdin=subprocess.DEVNULL)
            text, code = done.stdout.decode("utf-8", "replace"), done.returncode
        except FileNotFoundError:
            skip(f"Thiếu chương trình {command[0]}")
        except subprocess.TimeoutExpired as error:
            text, code = (error.stdout or b"").decode("utf-8", "replace") + "\n<quá thời gian>", 124
        if not quiet:
            shown = " ".join(pathlib.Path(str(c)).name if i == 0 else str(c) for i, c in enumerate(command))
            self.log("lenh.txt", f"$ {shown}\n{text}\n[mã thoát {code}]\n\n")
        return code, text

    def eye(self, *arguments, timeout=60, env=None):
        return self.run([self.app, *arguments], timeout, env)

    def start(self, command):
        try:
            process = subprocess.Popen([str(c) for c in command], stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            self.children.append(process)
            return process
        except FileNotFoundError:
            skip(f"Thiếu chương trình {command[0]}")

    def root(self):
        if os.geteuid() != 0:
            skip("Cần quyền root: chạy lại với sudo")

    def interface(self):
        if self.args.interface:
            return self.args.interface
        return default_route()[0] or skip("Không tìm thấy card mạng; thêm --interface <card>")


def installed(app):
    """Did the package manager install this program?"""
    for command in (["dpkg", "-S", app], ["rpm", "-qf", app]):
        try:
            if subprocess.run([str(c) for c in command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              check=False).returncode == 0:
                return True
        except OSError:
            pass
    return False


def unit(*names):
    """Properties of the service, from systemd."""
    try:
        done = subprocess.run(["systemctl", "show", SERVICE, "-p", ",".join(names)], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=False)
    except OSError:
        return {name: "" for name in names}
    found = dict(line.split("=", 1) for line in done.stdout.decode("utf-8", "replace").splitlines() if "=" in line)
    return {name: found.get(name, "") for name in names}


def find_app(given):
    here = pathlib.Path(__file__).resolve()
    places = [given] if given else []
    if not given:
        if installed(SERVICE_APP):  # what people use comes before a build folder
            places.append(SERVICE_APP)
        for root in here.parents:
            places += [root / "build/unix-full/eye_horus", root / "bin/eye_horus"]
        places += [shutil.which("eye_horus")]
    for place in places:
        if place and os.access(place, os.X_OK) and os.path.isfile(place):
            return pathlib.Path(place).resolve()
    sys.exit("Không tìm thấy eye_horus. Cài gói trước, hoặc thêm --app <đường dẫn>.")


def default_route():
    """Interface and gateway of the default route, from the kernel."""
    try:
        for line in pathlib.Path("/proc/net/route").read_text().splitlines()[1:]:
            part = line.split()
            if part[1] == "00000000" and int(part[3], 16) & 2:
                return part[0], socket.inet_ntoa(struct.pack("<I", int(part[2], 16)))
    except (OSError, IndexError, ValueError):
        pass
    return "", ""


def stop(process, how=signal.SIGINT):
    if process.poll() is None:
        process.send_signal(how)
        try:
            process.wait(15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def interface_address(name):
    import fcntl
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            return socket.inet_ntoa(fcntl.ioctl(s, 0x8915, struct.pack("256s", name.encode()[:15]))[20:24])
        except OSError:
            return ""


def ping_target(bench, interface):
    """The gateway, or what the user named inside the local network."""
    target = bench.args.target or (default_route()[1] if interface == default_route()[0] else "")
    if not target:
        skip("Không biết ping máy nào: thêm --target <địa chỉ của một máy của bạn trong mạng này>")
    if not re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", target) or not Redactor.LOCAL.match(target):
        skip("--target phải là địa chỉ IPv4 nội bộ")
    return target


def open_gui(bench):
    """The running service for an installed package, else an interface of our own for developers."""
    if bench.app != SERVICE_APP or not installed(bench.app):
        return Gui(bench)
    bench.root()
    if unit("ActiveState")["ActiveState"] != "active":
        skip("Dịch vụ chưa chạy: sudo systemctl enable --now eye-horus")
    return ServiceGui(bench)


class Gui:
    """The graphical interface with an empty data directory of its own."""

    def __init__(self, bench, siem=True):
        self.bench, self.lines = bench, []
        if siem:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                try:
                    s.bind(("0.0.0.0", SIEM_PORT))
                except OSError:
                    skip("Cổng UDP 5514 đang bận: đóng Eye Horus đang chạy rồi thử lại")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.data = bench.temp / "gui"
        self.data.mkdir(exist_ok=True)
        self.process = bench.start([bench.app, "--gui", "--no-open", "--port", self.port, "--data-dir", self.data])
        self.pid = self.process.pid
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.key = ""
        deadline = time.time() + 20
        while time.time() < deadline and not self.key and self.process.poll() is None:
            for line in list(self.lines):
                found = re.search(r"[?&]key=([0-9a-f]{32})", line)
                self.key = found[1] if found else self.key
            time.sleep(0.1)
        if not self.key:
            stop(self.process)
            raise Outcome(FAIL, "Giao diện không khởi động được: " + " ".join(self.lines)[-300:])
        # The address is printed after the port is open, so it answers from here on.
        if siem:
            self.call("siem/set", on="1", forward="")

    def _read(self):
        for raw in self.process.stdout:
            self.lines.append(raw.decode("utf-8", "replace").strip())

    def call(*target, timeout=5, **values):
        self, page = target  # so that a value may be called "page" or "name"; Python 3.6 has no "/"
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/{page}",
            data=urllib.parse.urlencode(values).encode() if values else None,
            headers={"Cookie": f"eye_horus_{self.port}={self.key}", "X-Eye-Horus": "1"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=timeout) as answer:
            return json.load(answer)

    def wait_for(self, wanted, seconds):
        """The open incidents once wanted(incident) holds for one, and all of them."""
        deadline = time.time() + seconds
        while True:
            state = self.call("siem")
            for item in state["incidents"]:
                if wanted(item):
                    return item, state
            if time.time() > deadline:
                return None, state
            time.sleep(1)

    def died(self):
        """Exit code of the program, or None while it runs."""
        return self.process.poll()

    def close(self):
        stop(self.process)
        self.bench.log("giao-dien.txt", re.sub(r"[0-9a-f]{32}", "<khóa>", "\n".join(self.lines)))


class ServiceGui(Gui):
    """The interface of the running service, with the real data of the user. Only the security log
    is turned on for the test, and put back afterwards."""

    def __init__(self, bench, siem=True):
        self.bench, self.data, self.forward, self.was_on = bench, SERVICE_DATA, "", True
        self.connect()
        bench.production = True
        if siem:
            now = self.call("siem")
            self.was_on, self.forward = now["on"], now.get("forward", "")
            if not self.was_on:
                self.call("siem/set", on="1", forward=self.forward)

    def connect(self, seconds=30):
        """Reads the address again: every start of the service makes a new key."""
        deadline = time.time() + seconds
        while True:
            state = unit("ActiveState", "MainPID")
            try:
                port, self.key = (self.data / "gui-session").read_text().split()
                self.port, self.pid = int(port), int(state["MainPID"])
                if state["ActiveState"] == "active" and self.pid:
                    self.call("state")
                    return
            except (OSError, ValueError, urllib.error.URLError):
                pass
            if time.time() > deadline:
                raise Outcome(FAIL, f"Dịch vụ không trả lời sau {seconds} giây")
            time.sleep(0.5)

    def died(self):
        return None if unit("MainPID")["MainPID"] == str(self.pid) else "dịch vụ đã khởi động lại"

    def close(self):
        if not self.was_on:
            try:
                self.call("siem/set", on="", forward=self.forward)
            except (urllib.error.URLError, OSError, ValueError):
                print("  Không tắt lại được Nhật ký bảo mật; hãy tắt trong giao diện.")


# --- Tests ---

def test_app(bench):
    code, text = bench.eye("--version")
    if code or "Eye Horus" not in text:
        raise Outcome(FAIL, "Không chạy được --version")
    code, text = bench.eye("--field", "check", timeout=90)
    if code or "Packet capture" not in text:
        raise Outcome(FAIL, "Lệnh --field check bị lỗi")
    code, text = bench.eye("--field", "doctor")
    if code not in (0, 3):
        raise Outcome(FAIL, "Lệnh --field doctor bị lỗi")
    print(text)
    missing = [line[8:].split(":")[0].strip() for line in text.splitlines() if line.startswith("[THIẾU]")]
    limited = [line[6:].split(":")[0].strip() for line in text.splitlines() if line.startswith("[!]")]
    gui = Gui(bench, siem=False)
    try:
        gui.call("state")
    finally:
        gui.close()
    if gui.process.returncode:
        raise Outcome(FAIL, f"Giao diện thoát với mã {gui.process.returncode}")
    raise Outcome(PASS, "Chạy được" + (f"; máy này thiếu: {', '.join(missing)}" if missing else ""),
                  thieu=missing, han_che=limited)


def test_service(bench):
    """The installed service: few rights, nothing open to the network, back after a crash."""
    bench.root()
    if not installed(bench.app) or bench.app != SERVICE_APP:
        skip("Cài gói .deb hoặc .rpm trước; bản trong thư mục build không phải thứ người dùng chạy")
    state = unit("ActiveState", "MainPID", "WatchdogUSec")
    if state["ActiveState"] != "active":
        skip("Dịch vụ chưa chạy: sudo systemctl enable --now eye-horus")
    for check in (["dpkg", "-V", "eye-horus"], ["rpm", "-V", "eye-horus"]):
        if shutil.which(check[0]) and (check[0] != "rpm" or not shutil.which("dpkg")):
            changed = [line for line in bench.run(check)[1].splitlines() if " c " not in line and "/" in line
                       and not ("missing" in line and "/usr/share/doc/" in line)]  # small systems leave documents out
            if changed:
                raise Outcome(FAIL, "File của gói đã bị sửa sau khi cài: " + changed[0].split()[-1])
    problem, admin = service_rights(read_text(f"/proc/{state['MainPID']}/status"))
    if problem:
        raise Outcome(FAIL, problem)
    exposure = re.search(r"exposure level for \S+: ([\d.]+)",
                         bench.run(["systemd-analyze", "security", SERVICE, "--no-pager"])[1])
    score = float(exposure[1]) if exposure else 10.0
    if score > 4:
        raise Outcome(FAIL, f"systemd chấm mức phơi bày {score}, cần không quá 4", muc_phoi_bay=score)

    gui = ServiceGui(bench, siem=False)
    journal = bench.run(["journalctl", "--quiet", "--no-pager", "-u", SERVICE], quiet=True)[1]
    if gui.key in journal:
        raise Outcome(FAIL, "Khóa mở giao diện nằm trong nhật ký hệ thống")
    loose = [p.name for p in SERVICE_DATA.resolve().rglob("*") if p.stat().st_mode & 0o077]
    if loose or SERVICE_DATA.resolve().stat().st_mode & 0o077:
        raise Outcome(FAIL, "Người dùng khác đọc được dữ liệu của dịch vụ", file=len(loose))
    address = interface_address(default_route()[0]) if default_route()[0] else ""
    if address:
        try:
            socket.create_connection((address, gui.port), 2).close()
            raise Outcome(FAIL, "Máy khác trong mạng mở được giao diện")
        except OSError:
            pass

    def devices():
        return sorted(item["ip"] for item in gui.call("state", timeout=10).get("devices", []))

    before, pid, measures = devices(), gui.pid, {"muc_phoi_bay": score}
    print("  Dừng đột ngột rồi khởi động lại dịch vụ, mất khoảng 20 giây...", flush=True)
    for name, act in (("tu_phuc_hoi_giay", lambda: os.kill(pid, signal.SIGKILL)),
                      ("khoi_dong_lai_giay", lambda: bench.run(["systemctl", "restart", SERVICE], timeout=90))):
        began = time.time()
        act()
        time.sleep(0.5)
        gui.connect(60)
        measures[name] = round(time.time() - began, 1)
        if gui.pid == pid or devices() != before:
            raise Outcome(FAIL, "Dịch vụ mất dữ liệu sau khi khởi động lại", **measures)
        pid = gui.pid
    stopped = bench.run(["journalctl", "--quiet", "--no-pager", "-u", SERVICE, "-n", "30"])[1]
    if "State 'stop-sigterm' timed out" in stopped:
        raise Outcome(FAIL, "Dịch vụ không tự dừng, systemd phải ép dừng", **measures)
    measures["thiet_bi"] = len(before)
    if bench.run(["systemctl", "is-enabled", SERVICE])[0]:
        raise Outcome(REVIEW, "Dịch vụ tốt nhưng chưa tự chạy khi mở máy: sudo systemctl enable eye-horus, rồi "
                      "chạy lại", **measures)
    raise Outcome(PASS, f"Không chạy bằng root, mức phơi bày {score}, tự phục hồi sau "
                  f"{measures['tu_phuc_hoi_giay']} giây, giữ đủ {len(before)} thiết bị"
                  + ("; đã được thêm quyền CAP_NET_ADMIN" if admin else ""), **measures)


def capture_in_service(bench, card, ours):
    """Starts a capture like the button on the page. Returns what ends it: the text of an error."""
    gui = open_gui(bench)
    gui.call("capture", interface=card, seconds=14, save=1)

    def finish():
        deadline = time.time() + 30
        while time.time() < deadline:
            job = gui.call("capture")
            job = job.get("job", job)
            if not job["running"]:
                made = SERVICE_DATA / "captures" / pathlib.Path(job["file"]).name
                if job["file"]:
                    shutil.copyfile(made, ours)
                    made.unlink()  # ours, and it holds the addresses of other traffic
                return job["error"]
            time.sleep(0.5)
        return "không dừng đúng giờ"
    return finish


def test_wifi(bench):
    root = os.geteuid() == 0
    _, text = bench.run(["iw", "dev"])
    cards = [bench.args.interface] if bench.args.interface else re.findall(r"^\s+Interface (\S+)", text, re.M)
    if not cards:
        skip("iw không thấy card Wi-Fi nào. Máy ảo cần card Wi-Fi USB")
    code, text = bench.eye("--field", "wifi" if root else "wifi-cached", timeout=60)
    reference = {}
    for card in cards:  # the same scan, read from the kernel by another program
        reference.update(iw_networks(bench.run(["iw", "dev", card, "scan", "dump"])[1]))
    if code not in (0, 3):
        raise Outcome(FAIL, f"Lệnh quét Wi-Fi lỗi, mã {code}")
    note = re.search(r"^Note: (.*)$", text, re.M)
    if root and "system cache" in text:
        raise Outcome(FAIL, "Không quét mới được: " + (note[1] if note else "không rõ lý do"))
    try:
        compare_wifi(app_networks(text), reference)
    except Outcome as outcome:
        if root or outcome.status != PASS:
            raise
        raise Outcome(REVIEW, outcome.summary + ". Đây là danh sách có sẵn; chạy lại với sudo để quét mới",
                      **outcome.measures) from None


def test_capture(bench):
    bench.root()
    card = bench.interface()
    target = ping_target(bench, card)
    ours, theirs = bench.temp / "app.pcap", bench.temp / "tcpdump.pcap"
    secret = os.urandom(8)
    watcher = bench.start(["tcpdump", "-i", card, "-U", "-w", theirs, "icmp"])
    app = finish = None
    try:
        if bench.app == SERVICE_APP:  # with the few rights of the service, not as root
            finish = capture_in_service(bench, card, ours)
        else:
            app = bench.start([bench.app, "--field", "capture", card, "14", ours])
        time.sleep(3)
        bench.run(["ping", "-I", card, "-c", "20", "-i", "0.3", "-p", secret.hex(), target], timeout=30)
        if finish:
            error = finish()
        else:
            text = app.communicate(timeout=40)[0].decode("utf-8", "replace")
            bench.log("lenh.txt", f"$ eye_horus --field capture {card} 14\n{text}\n[mã thoát {app.returncode}]\n")
            error = text.strip().splitlines()[-1] if app.returncode else ""
    finally:
        if app:
            stop(app)
        stop(watcher)
    if error or not ours.exists():
        raise Outcome(FAIL, "Eye Horus không bắt được gói: " + (error or "không có file"))
    if not theirs.exists():
        skip("tcpdump không ghi được file")
    compare_capture(ours.read_bytes(), theirs.read_bytes(), secret)


def test_cable(bench):
    bench.root()
    card = bench.interface()
    if pathlib.Path(f"/sys/class/net/{card}/phy80211").exists():
        skip(f"{card} là card Wi-Fi; thêm --interface <card mạng dây>")
    seen = bench.temp / "lldp.pcap"
    watcher = bench.start(["tcpdump", "-i", card, "-U", "-w", seen,
                           "ether proto 0x88cc or ether host 01:00:0c:cc:cc:cc"])
    try:
        time.sleep(1)
        print(f"  Nghe trên {card} trong {bench.args.seconds} giây...", flush=True)
        code, text = bench.eye("--field", "listen", card, bench.args.seconds, bench.temp / "map",
                               timeout=bench.args.seconds + 30)
    finally:
        stop(watcher)
    if code not in (0, 3):
        raise Outcome(FAIL, "Lệnh --field listen bị lỗi")
    link, frames = pcap_frames(seen.read_bytes()) if seen.exists() else (1, [])
    cdp = sum(1 for f in frames if f[:6] == bytes.fromhex("01000ccccccc") and f[20:22] == b"\x20\x00")
    own = bytes.fromhex(read_text(f"/sys/class/net/{card}/address").strip().replace(":", ""))
    compare_cable(text, lldp_neighbours(link, frames, own), cdp, bench.args.label)


def snmp_settings(version):
    env = os.environ
    if version == "2c":
        if not env.get("NETMON_SNMP_COMMUNITY"):
            skip("Đặt NETMON_SNMP_COMMUNITY và NETMON_SNMP_ALLOW_LEGACY=1 trước (xem ACCEPTANCE_VI.md)")
        return f"defVersion 2c\ndefCommunity {env['NETMON_SNMP_COMMUNITY']}\n"
    if not all(env.get(name) for name in ("NETMON_SNMP_USER", "NETMON_SNMP_AUTH", "NETMON_SNMP_PRIV")):
        skip("Đặt NETMON_SNMP_USER, NETMON_SNMP_AUTH và NETMON_SNMP_PRIV trước (xem ACCEPTANCE_VI.md)")
    return (f"defVersion 3\ndefSecurityLevel authPriv\ndefSecurityName {env['NETMON_SNMP_USER']}\n"
            f"defAuthType SHA-256\ndefAuthPassphrase {env['NETMON_SNMP_AUTH']}\n"
            f"defPrivType AES\ndefPrivPassphrase {env['NETMON_SNMP_PRIV']}\n")


def test_snmp(bench):
    host = bench.args.target or skip("Thêm --target <địa chỉ switch>")
    settings = snmp_settings(bench.args.snmp)
    code, text = bench.eye("--field", "snmp", host, bench.args.snmp, bench.temp / "map", timeout=90)
    # Passwords go through a private file: other users can read command lines.
    folder = bench.temp / "snmp"
    folder.mkdir(mode=0o700)
    (folder / "snmp.conf").write_text(settings)
    env = dict(os.environ, SNMPCONFPATH=str(folder), SNMP_PERSISTENT_DIR=str(folder / "state"), MIBS="")
    failed, walk = bench.run(["snmpwalk", "-On", host, ".1.0.8802.1.1.2.1.4.1.1.5"], 90, env)
    if failed or "Timeout" in walk:
        skip("snmpwalk cũng không đọc được switch này: kiểm tra địa chỉ, tài khoản và SNMP trên switch")
    expected = len(re.findall(r"^\.1\.0\.8802\.1\.1\.2\.1\.4\.1\.1\.5\.\d+", walk, re.M))
    found = re.search(r": (\d+) neighbours in its LLDP table", text)
    if not found:
        raise Outcome(FAIL, f"snmpwalk đọc được {expected} láng giềng, Eye Horus lỗi (mã {code})", snmpwalk=expected)
    measures = {"eye_horus": int(found[1]), "snmpwalk": expected}
    if int(found[1]) != expected:
        raise Outcome(FAIL, f"Eye Horus đọc {found[1]} láng giềng, snmpwalk đọc {expected}", **measures)
    if not expected:
        raise Outcome(REVIEW, "Đọc được switch nhưng bảng LLDP trống; cần một switch có láng giềng", **measures)
    raise Outcome(PASS, f"{expected} láng giềng, trùng với snmpwalk", **measures)


def fetch(url, headers=None, body=None):
    request = urllib.request.Request(url, data=body, headers=headers or {})
    trust = ssl.create_default_context()
    # The chain and the name are still checked. Strict mode, new in Python 3.13, also refuses
    # private CAs without a "key usage" field, which curl and Eye Horus accept.
    trust.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    try:
        with urllib.request.urlopen(request, timeout=20, context=trust) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as error:
        skip(f"Máy chủ trả lời mã {error.code}: kiểm tra khóa và quyền đọc")
    except (urllib.error.URLError, OSError) as error:
        if isinstance(getattr(error, "reason", None), ssl.SSLCertVerificationError):
            skip("Máy này chưa tin chứng chỉ của máy chủ: thêm CA theo mục Wazuh trong ACCEPTANCE_VI.md")
        # The reason never holds the address, which may carry a key.
        skip(f"Không nối được tới máy chủ: {getattr(error, 'reason', type(error).__name__)}")
    except ValueError:
        skip("Máy chủ không trả lời JSON: kiểm tra lại địa chỉ")


def hub_answer(bench, prefix, title):
    env = {k: v for k, v in os.environ.items() if not k.startswith("EYE_HORUS_") or k.startswith(prefix)}
    data = bench.temp / "hub"
    data.mkdir(exist_ok=True)
    found = app_system(bench.eye("--hub", "systems", data, "--en", timeout=90, env=env)[1], title)
    if isinstance(found, str):
        raise Outcome(FAIL, f"Đọc trực tiếp được, nhưng Eye Horus báo: {found}")
    return found


def test_opmanager(bench):
    url, key = os.environ.get("EYE_HORUS_OPMANAGER_URL", ""), os.environ.get("EYE_HORUS_OPMANAGER_KEY", "")
    if not url or not key:
        skip("Đặt EYE_HORUS_OPMANAGER_URL và EYE_HORUS_OPMANAGER_KEY trước")
    base, query = url.rstrip("/"), "apiKey=" + urllib.parse.quote(key)
    headers = {"apiKey": key}
    devices = fetch(f"{base}/api/json/v2/device/listDevices?page=1&rows=1000&{query}", headers)
    alarms = fetch(f"{base}/api/json/alarm/listAlarms?{query}", headers)
    bench.log("cau-truc-opmanager.json", json.dumps({"listDevices": shape(devices), "listAlarms": shape(alarms)},
                                                    indent=1, ensure_ascii=False))
    rows = devices if isinstance(devices, list) else devices.get("rows")
    if not isinstance(rows, list) or not isinstance(alarms, list):
        raise Outcome(FAIL, "OpManager trả lời theo dạng khác tài liệu; gửi lại gói báo cáo để sửa")
    active = [a for a in alarms if str(a.get("numericSeverity")) != "5"]
    found = hub_answer(bench, "EYE_HORUS_OPMANAGER", "OpManager")
    measures = {"eye_horus_may": found[0], "opmanager_may": len(rows), "eye_horus_canh_bao": found[1],
                "opmanager_canh_bao": len(active)}
    if found[0] != len(rows):
        raise Outcome(FAIL, f"Eye Horus đọc {found[0]} thiết bị, OpManager có {len(rows)}", **measures)
    if active and not found[1]:
        raise Outcome(FAIL, f"OpManager có {len(active)} cảnh báo, Eye Horus không thấy", **measures)
    if not rows:
        raise Outcome(REVIEW, "Nối được, nhưng OpManager chưa có thiết bị nào", **measures)
    raise Outcome(PASS, f"{found[0]} thiết bị, {found[1]} cảnh báo, khớp với OpManager", **measures)


def test_wazuh(bench):
    import base64
    env = os.environ
    url = env.get("EYE_HORUS_ELASTIC_URL", "")
    if not url:
        skip("Đặt EYE_HORUS_ELASTIC_URL, EYE_HORUS_ELASTIC_USER và EYE_HORUS_ELASTIC_PASSWORD trước")
    headers = {"Content-Type": "application/json"}
    if env.get("EYE_HORUS_ELASTIC_USER"):
        pair = f"{env['EYE_HORUS_ELASTIC_USER']}:{env.get('EYE_HORUS_ELASTIC_PASSWORD', '')}"
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    body = json.dumps({"size": 1000, "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": "now-24h"}}}, {"range": {"rule.level": {"gte": 7}}}]}}}).encode()
    index = urllib.parse.quote(env.get("EYE_HORUS_ELASTIC_INDEX") or "wazuh-alerts-*", safe="*,")
    answer = fetch(f"{url.rstrip('/')}/{index}/_search?ignore_unavailable=true", headers, body)
    hits = answer.get("hits", {}).get("hits", [])
    bench.log("cau-truc-wazuh.json", json.dumps(shape(answer), indent=1, ensure_ascii=False))
    found = hub_answer(bench, "EYE_HORUS_ELASTIC", "Wazuh / Elastic")
    expected = len(wazuh_expected(answer))
    measures = {"wazuh": len(hits), "sau_khi_gop": expected, "eye_horus": found[1]}
    if not hits:
        raise Outcome(REVIEW, "Nối được, nhưng 24 giờ qua Wazuh chưa có cảnh báo từ mức 7. Xem cách tạo một "
                      "cảnh báo trong ACCEPTANCE_VI.md rồi chạy lại", **measures)
    # An alert may arrive between the two readings.
    if abs(found[1] - expected) > max(1, expected // 20):
        raise Outcome(FAIL, f"Wazuh có {expected} loại cảnh báo, Eye Horus thấy {found[1]}", **measures)
    raise Outcome(PASS, f"{len(hits)} cảnh báo của Wazuh gộp thành {found[1]}, khớp với đọc trực tiếp", **measures)


def test_login(bench):
    """Real failed logins on this computer, through the real sshd and the real journal."""
    for program in ("ssh", "journalctl"):
        if not shutil.which(program):
            skip(f"Thiếu chương trình {program}")
    try:
        socket.create_connection(("127.0.0.1", bench.args.ssh_port), 3).close()
    except OSError:
        skip("Máy này chưa bật SSH. Bật tạm: sudo systemctl start ssh, chạy xong thì sudo systemctl stop ssh")
    gui = open_gui(bench)
    try:
        if not gui.call("siem")["journal"]:
            raise Outcome(FAIL, "Eye Horus không đọc được nhật ký hệ thống")
        time.sleep(2)
        helper = bench.temp / "askpass"
        helper.write_text("#!/bin/sh\necho sai-mat-khau\n")
        helper.chmod(0o700)
        env = dict(os.environ, SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE="force", DISPLAY=":0")
        began = time.time()
        # The same journal, read by the system's own program. How many tries of one connection
        # sshd writes down depends on its settings, so it is counted.
        def count():
            return bench.run(["journalctl", "--quiet", "--no-pager", f"--since=@{int(began)}", "_COMM=sshd", "+",
                              "_COMM=sshd-session"], 30)[1].count("Failed password for invalid user eyehorus-nghiemthu")

        for _ in range(6):
            _, text = bench.run(
                ["ssh", "-p", str(bench.args.ssh_port), "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o",
                 "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no", "-o",
                 "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=2",
                 "eyehorus-nghiemthu@127.0.0.1", "true"], 60, env)
            if "publickey" in text and "password" not in text:
                skip("SSH của máy này không cho dùng mật khẩu (tốt cho bảo mật), nên không thử được")
            time.sleep(0.5)
            if count() >= 6:
                break
        found, state = gui.wait_for(lambda item: item["rule"] == "bruteforce" and item["last"] >= int(began), 20)
        received = sum(item["count"] for item in state["events"]
                       if item["user"] == "eyehorus-nghiemthu" and item["time"] >= int(began))
        seen = count()
        measures = {"journalctl": seen, "su_kien": received, "giay": round(time.time() - began, 1)}
        if not found and seen < 5:
            skip(f"journalctl chỉ thấy {seen} lần đăng nhập sai. "
                 + ("Chạy lại với sudo" if os.geteuid() else "Xem SSH ghi nhật ký ở đâu"))
        if not found and received >= 5:
            raise Outcome(REVIEW, f"Eye Horus đọc đủ {received} lần đăng nhập sai nhưng không mở báo động mới. Nếu "
                          "bạn vừa xử lý báo động này, nó đang trong thời gian im lặng", **measures)
        if not found:
            raise Outcome(FAIL, f"Nhật ký có {seen} lần đăng nhập sai nhưng Eye Horus không báo "
                                f"(nhận {received} sự kiện)", **measures)
        raise Outcome(PASS, f"Báo đúng: {found['vi']}", **measures)
    finally:
        gui.close()


def test_suricata(bench):
    """Suricata watches the real card with one harmless rule; its alert must arrive."""
    bench.root()
    card = bench.interface()
    target = ping_target(bench, card)
    if not shutil.which("suricata"):
        skip("Chưa cài Suricata: sudo apt install suricata")
    logs, rules = bench.temp / "suricata", bench.temp / "nghiem-thu.rules"
    logs.mkdir()
    rules.write_text(f'alert icmp any any -> any any (msg:"{MARK}"; itype:8; classtype:misc-activity; '
                     'sid:9900001; rev:1;)\n')
    eve = logs / "eve.json"
    gui, began = open_gui(bench), int(time.time())
    ids = None
    try:
        # -S: only this rule. The settings of the installed Suricata are read, not changed.
        ids = bench.start(["suricata", "-c", bench.args.suricata_config, "-i", card, "-S", rules, "-l", logs,
                           "--pidfile", bench.temp / "suricata.pid"])
        text = []
        threading.Thread(target=lambda: [text.append(x.decode("utf-8", "replace")) for x in ids.stdout],
                         daemon=True).start()
        deadline = time.time() + 90
        while time.time() < deadline and ids.poll() is None and not any("ngine started" in x for x in text):
            time.sleep(0.5)
        if not any("ngine started" in x for x in text):
            bench.log("suricata.txt", "".join(text))
            skip("Suricata không khởi động được, xem suricata.txt trong gói báo cáo")
        time.sleep(3)
        bench.run(["ping", "-I", card, "-c", "5", "-i", "0.5", target], timeout=30)
        sent = alerts = 0
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        deadline, at = time.time() + 20 + bench.args.minutes * 60, 0
        quiet_until = time.time() + 5 + bench.args.minutes * 60
        while time.time() < deadline and (not alerts or time.time() < quiet_until):
            if eve.exists():
                with eve.open("rb") as stream:
                    stream.seek(at)
                    for line in stream:
                        if not line.endswith(b"\n"):
                            break
                        at += len(line)
                        alerts += MARK.encode() in line
                        sent += 1
                        if len(line) < 8000:
                            sender.sendto(line.rstrip(), ("127.0.0.1", SIEM_PORT))
            time.sleep(0.5)
        bench.log("suricata.txt", "".join(text))
        if not alerts:
            skip("Suricata không báo gì về gói ping; kiểm tra card đang dùng (--interface)")
        found, state = gui.wait_for(lambda item: MARK in item["en"] and item["last"] >= began, 10)
        others = [item["en"] for item in state["incidents"] if MARK not in item["en"] and item["last"] >= began]
        measures = {"dong_eve": sent, "canh_bao_suricata": alerts, "bao_dong_khac": len(others)}
        bench.log("bao-dong-khac.txt", "\n".join(others))
        if not found:
            raise Outcome(FAIL, f"Suricata có {alerts} cảnh báo nhưng Eye Horus không hiện", **measures)
        if found["source"] != interface_address(card) or found["address"] != target:
            raise Outcome(FAIL, "Cảnh báo ghi sai nguồn hoặc đích", **measures)
        raise Outcome(PASS, f"Cảnh báo của Suricata hiện đúng nguồn và đích"
                      + (f"; có thêm {len(others)} báo động khác cần xem" if others else ""), **measures)
    finally:
        if ids:
            stop(ids)
        gui.close()


def test_soak(bench):
    gui = open_gui(bench)
    samples, failures, began = [], 0, time.time()
    minutes = bench.args.minutes or LONG_SOAK
    if isinstance(gui, ServiceGui):
        if not gui.call("state").get("devices"):
            gui.close()
            skip("Dịch vụ chưa theo dõi thiết bị nào. Mở giao diện, thêm thiết bị thật của bạn rồi chạy lại")
    else:
        try:
            gateway = default_route()[1]
            if gateway:
                gui.call("device", name="gateway", ip=gateway)
        except (urllib.error.URLError, OSError, ValueError) as error:
            bench.log("lenh.txt", f"device: {error}\n")
    print(f"  Chạy {minutes:g} phút. Dừng sớm bằng Ctrl+C, kết quả tới lúc đó vẫn được ghi.", flush=True)
    try:
        while time.time() - began < minutes * 60 and gui.died() is None:
            status = pathlib.Path(f"/proc/{gui.pid}/status").read_text()
            files = len(os.listdir(f"/proc/{gui.pid}/fd"))
            samples.append((round(time.time() - began), int(re.search(r"VmRSS:\s+(\d+)", status)[1]), files))
            for page in ("state", "siem", "flow"):
                try:
                    gui.call(page)
                except (urllib.error.URLError, OSError, ValueError):
                    failures += 1
            time.sleep(min(10.0, minutes * 6))
    except KeyboardInterrupt:
        pass
    except (FileNotFoundError, ProcessLookupError, TypeError):
        pass  # it ended between two looks; judged below
    died = gui.died()
    gui.close()
    bench.log("mau.csv", "giay,ram_kb,file_mo\n" + "\n".join(",".join(map(str, s)) for s in samples))
    if died is not None:
        raise Outcome(FAIL, f"Chương trình tự dừng sau {(time.time() - began) / 60:.0f} phút: {died}")
    judge_soak(samples, failures, (time.time() - began) / 60)


TESTS = {"app": test_app, "service": test_service, "wifi": test_wifi, "capture": test_capture, "login": test_login,
         "suricata": test_suricata, "cable": test_cable, "snmp": test_snmp, "wazuh": test_wazuh,
         "opmanager": test_opmanager, "soak": test_soak}


# --- Results ---

def fingerprint(app):
    return hashlib.sha256(app.read_bytes()).hexdigest()[:12]


def source_version(app):
    for folder in app.parents:
        if (folder / ".git").exists():
            try:
                done = subprocess.run(["git", "-c", f"safe.directory={folder}", "-C", folder, "rev-parse", "--short",
                                       "HEAD"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
                return done.stdout.decode().strip()
            except OSError:
                break
    return ""


def give_back(path):
    """Files made under sudo belong to the person who ran it."""
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID") or -1)
        for item in [path, *path.rglob("*")] if path.is_dir() else [path]:
            os.chown(item, uid, gid, follow_symlinks=False)


def run_test(args, name):
    bench = Bench(args)
    print(f"[{name}] {(REQUIRED | EQUIPMENT)[name]}", flush=True)
    began = datetime.datetime.now().astimezone()
    try:
        TESTS[name](bench)
        raise Outcome(FAIL, "Bài kiểm tra không có kết luận")
    except Outcome as outcome:
        result = outcome
    except KeyboardInterrupt:
        result = Outcome(SKIP, "Người dùng dừng")
    except Exception as error:  # a defect of this kit is also worth reporting
        import traceback
        bench.log("loi-kich-ban.txt", traceback.format_exc())
        result = Outcome(FAIL, f"Lỗi trong kịch bản: {type(error).__name__}")
    finally:
        for process in bench.children:
            stop(process)
        shutil.rmtree(bench.temp, ignore_errors=True)
    system = re.search(r'^PRETTY_NAME="?(.*?)"?$', read_text("/etc/os-release"), re.M)
    record = {"test": name, "status": result.status, "summary": bench.redactor.clean(result.summary),
              "measures": result.measures, "time": began.isoformat(timespec="seconds"),
              "app": fingerprint(bench.app), "commit": source_version(bench.app),
              "system": system[1] if system else "", "kernel": platform.release(), "root": os.geteuid() == 0,
              "production": bench.production}
    folder = bench.out / f"{began:%Y%m%d-%H%M%S}-{name}"
    folder.mkdir(parents=True, exist_ok=True)
    for file, text in bench.logs.items():
        (folder / file).write_text(text, encoding="utf-8")
    (folder / "ket-qua.json").write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")
    give_back(bench.out)
    print(f"  {result.status}: {record['summary']}\n", flush=True)
    return result.status


def read_text(path):
    try:
        return pathlib.Path(path).read_text(encoding="utf-8")
    except OSError:
        return ""


def newest(out, app):
    """Newest result of each test for this build; a passed one is not undone by a skipped one."""
    results, older = {}, 0
    for file in sorted(pathlib.Path(out).glob("*/ket-qua.json")):
        try:
            record = json.loads(file.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if record.get("app") != app:
            older += 1
        elif not (record["status"] in (SKIP, REVIEW) and results.get(record["test"], {}).get("status") == PASS):
            results[record["test"]] = record
    return results, older


def show_status(args):
    results, older = newest(args.out, fingerprint(find_app(args.app)))
    stable, rows = verdict(results, args.waive)
    lines = [f"{status:<18} {name:<10} {title}" + (f"\n{'':<30}{summary}" if summary else "")
             for _, name, title, status, summary in rows]
    print("\n".join(lines))
    if older:
        print(f"\n{older} kết quả thuộc bản build khác nên không được tính.")
    if not all(r.get("production") for r in results.values()):
        print("\nĐây là bản trong thư mục build. Stable chỉ tính cho gói đã cài và dịch vụ đang chạy.")
    absent = [name for _, name, _, status, _ in rows if status == "KHÔNG CÓ THIẾT BỊ"]
    print("\nKẾT LUẬN: " + ("ĐỦ ĐIỀU KIỆN gọi là Stable" if stable else "CHƯA đủ điều kiện Stable")
          + (f"; phải ghi rõ là chưa kiểm chứng với: {', '.join(absent)}" if absent else ""))
    return stable, rows


def report(args):
    stable, rows = show_status(args)
    out = pathlib.Path(args.out)
    if not out.is_dir():
        sys.exit("Chưa có kết quả nào để đóng gói.")
    lines = ["# Báo cáo nghiệm thu Eye Horus", "", f"Kết luận: {'đủ' if stable else 'CHƯA đủ'} điều kiện Stable.", "",
             "| Bài | Nhóm | Kết quả | Chi tiết |", "|---|---|---|---|"]
    lines += [f"| {name} | {group} | {status} | {summary.replace('|', '/')} |" for group, name, _, status, summary in rows]
    (out / "bao-cao.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    package = out / f"nghiem-thu-{datetime.datetime.now():%Y%m%d-%H%M%S}.tar.gz"
    with tarfile.open(package, "w:gz") as archive:
        archive.add(out / "bao-cao.md", "nghiem-thu/bao-cao.md")
        for file in sorted(out.glob("*-*/*")):
            if file.suffix in (".txt", ".json", ".csv"):
                archive.add(file, f"nghiem-thu/{file.parent.name}/{file.name}")
    give_back(out)
    print(f"\nĐã đóng gói: {package}\nĐịa chỉ MAC, IP ngoài, tên Wi-Fi, tên máy và mật khẩu đã được che. "
          "Hãy mở xem trước khi gửi.")
    return 0 if stable else 3


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Nghiệm thu Eye Horus trên thiết bị thật. Hướng dẫn: docs/ACCEPTANCE_VI.md",
        epilog="Bài kiểm tra: " + ", ".join(TESTS) + ". Lệnh khác: all (mọi bài không cần thiết bị riêng, trừ "
               "soak), status, report.")
    parser.add_argument("command", nargs="+", choices=[*TESTS, "all", "status", "report"], metavar="bài")
    parser.add_argument("--app", help="đường dẫn tới eye_horus")
    parser.add_argument("--out", default="nghiem-thu", help="thư mục kết quả (mặc định: nghiem-thu)")
    parser.add_argument("-i", "--interface", help="card mạng (mặc định: card đang ra internet)")
    parser.add_argument("--target", help="switch để đọc SNMP, hoặc máy nội bộ để ping thay cho gateway")
    parser.add_argument("--label", help="cổng ghi trên switch, để đối chiếu bài cable")
    parser.add_argument("--seconds", type=int, default=65, help="thời gian nghe LLDP/CDP (mặc định 65)")
    parser.add_argument("--snmp", choices=["2c", "3"], default="3", help="phiên bản SNMP (mặc định 3)")
    parser.add_argument("--minutes", type=float, default=0, help="thời gian chạy soak (mặc định 480) hoặc nghe thêm Suricata")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--suricata-config", default="/etc/suricata/suricata.yaml")
    parser.add_argument("--waive", action="append", default=[], choices=list(EQUIPMENT),
                        help="thiết bị bạn không có; kết luận sẽ ghi rõ là chưa kiểm chứng")
    args = parser.parse_args(argv)
    if not sys.platform.startswith("linux"):
        sys.exit("Bộ nghiệm thu này chạy trên Linux/Kali.")
    if not 1 <= args.seconds <= 300 or args.minutes < 0:
        parser.error("--seconds từ 1 đến 300, --minutes không âm")
    names = []
    for command in args.command:
        names += ["app", "service", "wifi", "capture", "login", "suricata"] if command == "all" else [command]
    code, outcomes = 0, []
    for name in names:
        if name == "status":
            code = max(code, 0 if show_status(args)[0] else 3)
        elif name == "report":
            code = max(code, report(args))
        else:
            outcomes.append(run_test(args, name))
    # 1: a test failed; 3: nothing failed, but something is still open.
    return 1 if FAIL in outcomes else 3 if code or set(outcomes) - {PASS} else 0


if __name__ == "__main__":
    sys.exit(main())
