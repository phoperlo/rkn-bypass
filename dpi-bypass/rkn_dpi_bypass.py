#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rkn_dpi_bypass.py
=================
Локальный обход SNI/Host-DPI-блокировок (ТСПУ/РКН) для заданного списка доменов.
Windows x64, Python 3.8+. VPN/VPS не нужны.

Как работает:
  Через WinDivert перехватываются исходящие пакеты на TCP/443, TCP/80 и UDP/443.
  Для трафика к целевым доменам применяются техники десинхронизации DPI:

    fake      — перед настоящим ClientHello уходит 1..N копий пакета с подменённым
                SNI и маленьким TTL. DPI читает фейк первым и кэширует вердикт
                «домен не заблокирован»; до сервера фейк не доходит (умирает по TTL).
    split     — настоящий ClientHello дропается и уходит ДВУМЯ TCP-сегментами
                (чексуммы пересчитываются): DPI, не собирающий корректно TCP-поток,
                цельного SNI не видит.
    disorder  — сегменты уходят в обратном порядке (B, A): сервер собирает по seq,
                «наивный» DPI собирает в неправильном порядке.
    quic-drop — дроп UDP/443 заставляет браузер откатиться на TCP/TLS,
                где обход и работает.

  Весь остальной трафик просто пропускается насквозь без изменений.

Запуск: start.cmd (сам поднимет права администратора) либо вручную:
    python rkn_dpi_bypass.py [--ttl 6] [--mode midhost] [--disorder] ...

Первый запуск скачает WinDivert 2.2.2 (официальная подписанная сборка).
"""

import argparse
import ctypes
import io
import os
import ssl
import struct
import sys
import time
import urllib.request
import zipfile

BASE = os.path.dirname(os.path.abspath(__file__))

# ----------------------------- конфиг по умолчанию ---------------------------

DEFAULT_DOMAINS = (
    "rutracker.org\n"
    "rutracker.net\n"
    "rutracker.cc\n"
    "rutracker.cr\n"
    "rutracker.in\n"
    "rutracker.wiki\n"
)
DOMAINS_FILE = os.path.join(BASE, "domains.txt")

FAKE_HOST_DEFAULT = "www.wikipedia.org"

WINDIVERT_URLS = (
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
    "https://reqrypt.org/download/WinDivert-2.2.2-A.zip",
)

WINDIVERT_LAYER_NETWORK = 0

FILTER_STR = (
    "outbound and not loopback and "
    "(tcp and (tcp.DstPort == 443 or tcp.DstPort == 80) or udp and udp.DstPort == 443)"
)

# ----------------------------- чексуммы (чистый python) ----------------------


def _csum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def fix_checksums(pkt: bytearray, ihl: int) -> None:
    """Пересчитывает IP- и TCP-чексуммы на месте."""
    pkt[10:12] = b"\x00\x00"
    pkt[10:12] = _csum(bytes(pkt[:ihl])).to_bytes(2, "big")
    tcp_off = ihl
    tcp_len = int.from_bytes(pkt[2:4], "big") - ihl
    pkt[tcp_off + 16:tcp_off + 18] = b"\x00\x00"
    pseudo = bytes(pkt[12:20]) + b"\x00" + bytes([pkt[9]]) + tcp_len.to_bytes(2, "big")
    pkt[tcp_off + 16:tcp_off + 18] = _csum(
        pseudo + bytes(pkt[tcp_off:tcp_off + tcp_len])
    ).to_bytes(2, "big")


# ----------------------------- разбор пакетов --------------------------------


class Pkt:
    __slots__ = ("proto", "sport", "dport", "seq", "ihl", "payload_off", "payload")


def parse_packet(data: bytes):
    """IPv4 + TCP/UDP → Pkt | None. Ethernet-заголовка нет (слой NETWORK WinDivert)."""
    if len(data) < 40 or (data[0] >> 4) != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 20:
        return None
    proto = data[9]
    if proto not in (6, 17):
        return None
    p = Pkt()
    p.proto = proto
    p.ihl = ihl
    if proto == 17:
        if len(data) < ihl + 8:
            return None
        p.payload_off = ihl + 8
        p.sport = int.from_bytes(data[ihl:ihl + 2], "big")
        p.dport = int.from_bytes(data[ihl + 2:ihl + 4], "big")
        p.seq = 0
    else:
        tcp = data[ihl:]
        doff = (tcp[12] >> 4) * 4
        if doff < 20 or ihl + doff > len(data):
            return None
        p.payload_off = ihl + doff
        p.sport = int.from_bytes(tcp[0:2], "big")
        p.dport = int.from_bytes(tcp[2:4], "big")
        p.seq = int.from_bytes(tcp[4:8], "big")
    p.payload = data[p.payload_off:]
    return p


def find_sni(payload: bytes):
    """ClientHello → (host, rel_off, rel_len) в координатах payload, иначе None."""
    n = len(payload)
    if n < 43 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return None
    rec_len = int.from_bytes(payload[3:5], "big")
    end = min(n, 5 + rec_len)
    q = 43  # 5(rec) + 4(hs hdr) + 2(ver) + 32(random)
    try:
        q += 1 + payload[q]                       # session id
        if q + 2 > end:
            return None
        q += 2 + int.from_bytes(payload[q:q + 2], "big")   # ciphers
        if q + 1 > end:
            return None
        q += 1 + payload[q]                       # compression
        if q + 2 > end:
            return None
        ext_total = int.from_bytes(payload[q:q + 2], "big")
        q += 2
        ext_end = min(end, q + ext_total)
        while q + 4 <= ext_end:
            et = int.from_bytes(payload[q:q + 2], "big")
            el = int.from_bytes(payload[q + 2:q + 4], "big")
            d0 = q + 4
            if et == 0x0000 and d0 + 5 <= end:
                hl = int.from_bytes(payload[d0 + 3:d0 + 5], "big")
                ho = d0 + 5
                if 0 < hl and ho + hl <= end:
                    host = payload[ho:ho + hl].decode("ascii", "replace").lower()
                    return host.rstrip("."), ho, hl
            q = d0 + el
    except IndexError:
        return None
    return None


def http_host_span(payload: bytes):
    """→ (rel_off, rel_len) значения заголовка Host, иначе None."""
    n = min(len(payload), 1024)
    if n == 0 or payload[0:1] not in (b"G", b"H", b"P", b"O", b"D", b"C", b"T"):
        return None
    low = payload[:n].lower()
    i = low.find(b"host:")
    if i < 0:
        return None
    j = i + 5
    while j < n and payload[j:j + 1] in (b" ", b"\t"):
        j += 1
    e = low.find(b"\r\n", j)
    if e <= j:
        return None
    return j, e - j


# ----------------------------- домены ----------------------------------------


def load_domains(path: str):
    try:
        raw = open(path, encoding="utf-8", errors="ignore").read()
    except FileNotFoundError:
        raw = DEFAULT_DOMAINS
    out = set()
    for line in raw.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*."):
            line = line[2:]
        out.add(line.lstrip("."))
    return out


def host_matches(host: str, domains) -> bool:
    return host in domains or any(host.endswith("." + d) for d in domains)


# ----------------------------- сборка модифицированных пакетов ---------------


def build_fake(pkt_bytes: bytes, p: Pkt, host_abs: int, host_len: int,
               fake_host: str, ttl: int) -> bytes:
    """Копия пакета с подменённым SNI/Host и заниженным TTL (до сервера не дойдёт)."""
    pkt = bytearray(pkt_bytes)
    pkt[host_abs:host_abs + host_len] = (fake_host * 8).encode("ascii")[:host_len]
    pkt[8] = ttl & 0xFF
    fix_checksums(pkt, p.ihl)
    return bytes(pkt)


def build_split(pkt_bytes: bytes, p: Pkt, k: int):
    """Оригинальный пакет → два TCP-сегмента (A: payload[:k], B: payload[k:])."""
    head = bytes(pkt_bytes[:p.payload_off])
    pay = pkt_bytes[p.payload_off:]
    a = bytearray(head + pay[:k])
    a[2:4] = len(a).to_bytes(2, "big")
    b = bytearray(head + pay[k:])
    b[2:4] = len(b).to_bytes(2, "big")
    b[p.ihl + 4:p.ihl + 8] = ((p.seq + k) & 0xFFFFFFFF).to_bytes(4, "big")
    fix_checksums(a, p.ihl)
    fix_checksums(b, p.ihl)
    return bytes(a), bytes(b)


def split_point(mode: str, start: int, ln: int, plen: int):
    if mode == "midhost":            # разрез посередине SNI/Host — лучшее против ресемплинга
        return start + ln // 2
    if mode == "snibefore":          # SNI целиком уходит вторым сегментом
        return start
    if mode == "split2":             # разрез посередине пакета
        return plen // 2
    if mode == "afterheader":        # 1 байт + остальное
        return 1
    return None


# ----------------------------- WinDivert -------------------------------------


def ensure_windivert(target_dir: str) -> None:
    dll = os.path.join(target_dir, "WinDivert.dll")
    sysf = os.path.join(target_dir, "WinDivert64.sys")
    if os.path.exists(dll) and os.path.exists(sysf):
        return
    print("[*] Скачиваю WinDivert 2.2.2 (официальная подписанная сборка)…", flush=True)
    raw, last_err = None, None
    for url in WINDIVERT_URLS:
        try:
            raw = urllib.request.urlopen(url, timeout=90,
                                         context=ssl.create_default_context()).read()
            break
        except Exception as e:  # noqa: BLE001
            last_err = e
    if raw is None:
        raise SystemExit(
            f"[!] Не удалось скачать WinDivert ({last_err}).\n"
            f"    Скачай вручную {WINDIVERT_URLS[0]}\n"
            "    и положи из архива x64\\WinDivert.dll и x64\\WinDivert64.sys рядом со скриптом."
        )
    z = zipfile.ZipFile(io.BytesIO(raw))
    wanted = {}
    for name in z.namelist():
        nl = name.lower().replace("\\", "/")
        if nl.endswith("x64/windivert.dll"):
            wanted["WinDivert.dll"] = name
        elif nl.endswith("x64/windivert64.sys"):
            wanted["WinDivert64.sys"] = name
    if len(wanted) < 2:
        raise SystemExit("[!] В архиве не найдены x64/WinDivert.dll и x64/WinDivert64.sys")
    for dst, name in wanted.items():
        with open(os.path.join(target_dir, dst), "wb") as f:
            f.write(z.read(name))
    print("[+] WinDivert готов", flush=True)


def load_windivert(dll_path: str):
    wd = ctypes.WinDLL(dll_path, use_last_error=True)
    wd.WinDivertOpen.restype = ctypes.c_void_p
    wd.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_short, ctypes.c_uint64]
    for fn in ("WinDivertRecv", "WinDivertSend"):
        getattr(wd, fn).restype = ctypes.c_int
        getattr(wd, fn).argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
                                    ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p]
    wd.WinDivertClose.restype = ctypes.c_int
    wd.WinDivertClose.argtypes = [ctypes.c_void_p]
    return wd


def open_handle(wd, filter_str: str):
    ctypes.set_last_error(0)
    h = wd.WinDivertOpen(filter_str.encode("ascii"), WINDIVERT_LAYER_NETWORK, 0, 0)
    if h in (None, 0, 0xFFFFFFFFFFFFFFFF):
        err = ctypes.get_last_error()
        hints = {
            2: "WinDivert64.sys не найден рядом с WinDivert.dll",
            3: "путь к WinDivert64.sys не найден",
            5: "нужны права администратора — запускай через start.cmd",
            577: "драйвер заблокирован системой (WinDivert64.sys должен лежать рядом с DLL; "
                 "антивирус может ругаться на официальный подписанный драйвер)",
        }
        raise SystemExit(f"[!] WinDivertOpen error {err}: {hints.get(err, 'см. доку WinDivert')}")
    return h


# ----------------------------- основной движок -------------------------------


class Runner:
    def __init__(self, args):
        self.domains = load_domains(args.domains)
        if not self.domains:
            raise SystemExit("[!] Список доменов пуст")
        self.ttl = max(1, args.ttl)
        self.mode = args.mode
        self.disorder = args.disorder
        self.fake = not args.no_fake
        self.fake_host = args.fake_host
        self.fake_count = max(1, args.fake_count)
        self.quic_drop = not args.no_quic_drop

    # → (drop_original: bool, sends: list[bytes])
    def process(self, data: bytes):
        p = parse_packet(data)
        if p is None:
            return False, []
        if p.proto == 17:  # UDP/443 — QUIC
            return (True, []) if self.quic_drop else (False, [])
        if not p.payload:
            return False, []
        if p.dport == 443:
            sni = find_sni(p.payload)
            if sni is None:
                return False, []
            host, ro, rl = sni
            if not host_matches(host, self.domains):
                return False, []
            return self.desync(data, p, ro, rl)
        if p.dport == 80:
            span = http_host_span(p.payload)
            if span is None:
                return False, []
            vs, vl = span
            host = p.payload[vs:vs + vl].decode("ascii", "replace").lower().rstrip(".")
            if not host_matches(host, self.domains):
                return False, []
            return self.desync(data, p, vs, vl)
        return False, []

    def desync(self, data: bytes, p: Pkt, start: int, ln: int):
        sends = []
        if self.fake:
            for _ in range(self.fake_count):
                sends.append(build_fake(data, p, p.payload_off + start, ln,
                                        self.fake_host, self.ttl))
        if self.mode != "none":
            k = split_point(self.mode, start, ln, len(p.payload))
            if k and 0 < k < len(p.payload):
                a, b = build_split(data, p, k)
                sends += ([b, a] if self.disorder else [a, b])
                return True, sends  # оригинал дропнут, летят только A и B
        return False, sends        # только фейки, оригинал уходит следом

    @staticmethod
    def send_one(wd, h, pkt: bytes, addr, stats) -> None:
        buf = (ctypes.c_char * len(pkt)).from_buffer_copy(pkt)
        sent = ctypes.c_uint(0)
        if not wd.WinDivertSend(h, buf, len(pkt), ctypes.byref(sent), addr):
            stats["err"] += 1

    def run(self, wd, h) -> None:
        buf = ctypes.create_string_buffer(0xFFFF)
        addr = ctypes.create_string_buffer(64)
        n = ctypes.c_uint(0)
        stats = {"total": 0, "fake": 0, "split": 0, "drop": 0, "err": 0}
        last = time.time()
        print("[*] Перехват активен. Открывай сайт; статистика каждые 10 сек.", flush=True)
        while True:
            if not wd.WinDivertRecv(h, buf, 0xFFFF, ctypes.byref(n), addr):
                raise SystemExit(f"[!] WinDivertRecv error {ctypes.get_last_error()}")
            data = buf.raw[:n.value]
            stats["total"] += 1
            try:
                drop, sends = self.process(data)
            except Exception:  # noqa: BLE001 — при сбое парсинга не ломаем трафик
                stats["err"] += 1
                drop, sends = False, []
            for s in sends:
                self.send_one(wd, h, s, addr, stats)
            if not drop:
                self.send_one(wd, h, data, addr, stats)
            if len(sends) >= 2 and drop:
                stats["split"] += 1
            elif sends:
                stats["fake"] += 1
            elif drop:
                stats["drop"] += 1
            now = time.time()
            if now - last >= 10:
                last = now
                print(f"[стат] пакетов={stats['total']} fake={stats['fake']} "
                      f"split={stats['split']} quic-drop={stats['drop']} "
                      f"ошибки={stats['err']}", flush=True)


# ----------------------------- selftest (без админа и без DLL) ---------------


def _ch_payload(host: bytes) -> bytes:
    sni_entry = b"\x00" + len(host).to_bytes(2, "big") + host
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
            + b"\x00\x02\x13\x01"
            + b"\x01\x00"
            + len(sni_ext).to_bytes(2, "big") + sni_ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _wrap_ip_tcp(payload: bytes, dport: int = 443, seq: int = 1000) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", 55555, dport, seq, 0, 0x50, 0x18, 0xFFFF, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0x1234,
                     0x4000, 64, 6, 0,
                     _ip4("192.168.1.10"), _ip4("93.184.216.34"))
    pkt = bytearray(ip + tcp + payload)
    fix_checksums(pkt, 20)
    return bytes(pkt)


def _wrap_ip_udp(payload: bytes, dport: int = 443) -> bytes:
    udp = struct.pack(">HHHH", 5353, dport, 8 + len(payload), 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(payload), 0x1235,
                     0x4000, 64, 17, 0,
                     _ip4("192.168.1.10"), _ip4("93.184.216.34"))
    pkt = bytearray(ip + udp + payload)
    pkt[10:12] = _csum(bytes(pkt[:20])).to_bytes(2, "big")
    return bytes(pkt)


def _ip4(s: str) -> bytes:
    return bytes(int(x) for x in s.split("."))


def _verify_ip_csum(pkt: bytes, ihl: int) -> bool:
    zeroed = bytearray(pkt[:ihl])
    zeroed[10:12] = b"\x00\x00"
    return _csum(bytes(zeroed)) == int.from_bytes(pkt[10:12], "big")


def selftest() -> int:
    ok = True

    def check(name, cond):
        nonlocal ok
        print(f"  [{'OK' if cond else 'FAIL'}] {name}", flush=True)
        ok = ok and bool(cond)

    pay = _ch_payload(b"rutracker.org")
    pkt = _wrap_ip_tcp(pay)
    p = parse_packet(pkt)
    check("parse: dport/tcp payload", p is not None and p.dport == 443 and p.payload == pay)
    sni = find_sni(p.payload)
    check("sni: найден и корректен", sni is not None and sni[0] == "rutracker.org")
    check("domains: совпадение и суффиксы",
          host_matches("rutracker.org", {"rutracker.org"})
          and host_matches("t43.rutracker.org", {"rutracker.org"})
          and not host_matches("example.com", {"rutracker.org"}))

    host, ro, rl = sni
    fake = build_fake(pkt, p, p.payload_off + ro, rl, FAKE_HOST_DEFAULT, 6)
    fp = parse_packet(fake)
    check("fake: ttl=6", fp is not None and pkt[8] == 64 and fake[8] == 6)
    check("fake: ip csum", _verify_ip_csum(fake, 20))
    check("fake: tcp csum", _verify_tcp(fake))
    check("fake: fake-host записан", FAKE_HOST_DEFAULT[:rl].encode() in fake[p.payload_off:])
    check("fake: оригинальный пакет не тронут", pkt[8] == 64)

    k = split_point("midhost", ro, rl, len(pay))
    a, b = build_split(pkt, p, k)
    pa, pb = parse_packet(a), parse_packet(b)
    check("split: длины/полей", pa is not None and pb is not None)
    check("split: payload A+B == payload оригинала",
          pa.payload + pb.payload == pay)
    check("split: seq B = seq + k",
          int.from_bytes(b[20 + 4:20 + 8], "big") == 1000 + k)
    check("split: ip total len", int.from_bytes(a[2:4], "big") == len(a)
          and int.from_bytes(b[2:4], "big") == len(b))
    check("split: ip csum A/B", _verify_ip_csum(a, 20) and _verify_ip_csum(b, 20))

    r = Runner.__new__(Runner)
    r.domains = {"rutracker.org"}
    r.ttl, r.mode, r.disorder = 6, "midhost", False
    r.fake, r.fake_host, r.fake_count = True, FAKE_HOST_DEFAULT, 1
    r.quic_drop = True
    drop, sends = r.process(pkt)
    check("desync: оригинал дропнут, 3 пакета (fake + A + B)",
          drop is True and len(sends) == 3)

    other = _wrap_ip_tcp(_ch_payload(b"example.com"))
    check("чужой SNI проходит насквозь", r.process(other) == (False, []))

    http = (b"GET /forum/index.php HTTP/1.1\r\nHost: rutracker.org\r\n"
            b"User-Agent: t\r\n\r\n")
    hpkt = _wrap_ip_tcp(http, dport=80)
    drop, sends = r.process(hpkt)
    check("http: host найден и десинк применён", drop is True and len(sends) == 3)

    qpkt = _wrap_ip_udp(b"\x00" * 16)
    check("quic: udp/443 дропается", r.process(qpkt) == (True, []))

    print("\nselftest:", "PASSED" if ok else "FAILED", flush=True)
    return 0 if ok else 1


def _verify_tcp(pkt: bytes) -> bool:
    ihl = (pkt[0] & 0x0F) * 4
    zeroed = bytearray(pkt)
    zeroed[ihl + 16:ihl + 18] = b"\x00\x00"
    tcp_len = int.from_bytes(pkt[2:4], "big") - ihl
    pseudo = bytes(pkt[12:20]) + b"\x00" + bytes([pkt[9]]) + tcp_len.to_bytes(2, "big")
    return _csum(pseudo + bytes(zeroed[ihl:])) == int.from_bytes(pkt[ihl + 16:ihl + 18], "big")


# ----------------------------- main ------------------------------------------


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def parse_args():
    ap = argparse.ArgumentParser(
        description="Локальный обход SNI/Host-DPI-блокировок (Windows, WinDivert)")
    ap.add_argument("--ttl", type=int, default=6,
                    help="TTL фейк-пакета (умирает в пути; 3..16, дефолт 6)")
    ap.add_argument("--mode", default="midhost",
                    choices=["midhost", "snibefore", "split2", "afterheader", "none"],
                    help="точка разреза ClientHello (дефолт midhost)")
    ap.add_argument("--disorder", action="store_true",
                    help="слать сегменты в обратном порядке")
    ap.add_argument("--no-fake", action="store_true", help="отключить фейк-пакеты")
    ap.add_argument("--fake-host", default=FAKE_HOST_DEFAULT,
                    help="SNI, подставляемый в фейк (дефолт www.wikipedia.org)")
    ap.add_argument("--fake-count", type=int, default=1, help="число фейков")
    ap.add_argument("--no-quic-drop", action="store_true",
                    help="не дропать UDP/443 (QUIC)")
    ap.add_argument("--domains", default=DOMAINS_FILE, help="файл списка доменов")
    ap.add_argument("--selftest", action="store_true",
                    help="офлайн-самопроверка без прав администратора")
    return ap.parse_args()


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    except Exception:  # noqa: BLE001
        pass
    args = parse_args()
    if args.selftest:
        return selftest()
    if not is_admin():
        print("[!] Нужны права администратора. Запускай start.cmd "
              "или консоль от администратора.")
        return 1
    ensure_windivert(BASE)
    r = Runner(args)
    print(f"[*] Домены ({len(r.domains)}): " + ", ".join(sorted(r.domains)))
    print(f"[*] Стратегия: fake={'on' if r.fake else 'off'} (ttl={r.ttl}, "
          f"host={r.fake_host}, count={r.fake_count}), split={r.mode}, "
          f"disorder={'on' if r.disorder else 'off'}, "
          f"quic-drop={'on' if r.quic_drop else 'off'}")
    wd = load_windivert(os.path.join(BASE, "WinDivert.dll"))
    h = open_handle(wd, FILTER_STR)
    try:
        r.run(wd, h)
    except KeyboardInterrupt:
        pass
    finally:
        wd.WinDivertClose(h)
    print("[*] Остановлено.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
