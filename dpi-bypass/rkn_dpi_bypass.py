#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rkn_dpi_bypass.py (v1.1.0)
==========================
Локальный обход SNI/Host-DPI-блокировок (ТСПУ/РКН) для заданного списка доменов.
Windows x64, Python 3.8+. VPN/VPS не нужны.

v1.1.0 — стабильность:
  * guard от двойного запуска (два экземпляра перехватывают одни и те же пакеты
    и рвут TCP — самая частая причина «внезапно отвалилось»)
  * адаптивная лестница стратегий: перехватывается и входящий трафик, по RST
    от сервера после десинка стратегия автоматически меняется; при устойчивых
    успехах — возврат на более быструю
  * DNS-фикс: запросы DNS (UDP/53) к целевым доменам перехватываются и
    отвечаются из DoH-кэша (Cloudflare/Google) — отравленный DNS провайдера
    больше не ломает доступ; AAAA подавляется → трафик идёт по IPv4, где
    работает обход
  * domains.txt перечитывается на лету, без перезапуска

Как работает:
  Через WinDivert перехватываются исходящие пакеты на TCP/443, TCP/80, UDP/443,
  UDP/53 и входящие на TCP/443. Для целевых доменов применяются техники
  десинхронизации DPI:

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
    python rkn_dpi_bypass.py [--ttl 6] [--mode midhost] [--no-auto] ...

Первый запуск скачает WinDivert 2.2.2 (официальная подписанная сборка).
"""

import argparse
import ctypes
import io
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.request
import zipfile

BASE = os.path.dirname(os.path.abspath(__file__))
VERSION = "1.1.0"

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

# Лестница стратегий: авто-режим идёт по ней при RST-фэйлах и возвращается
# назад при устойчивых успехах. Первая — проверенная база.
STRATEGIES = (
    {"name": "fake ttl=6 + midhost",                "fake": True,  "ttl": 6,  "count": 1, "mode": "midhost",     "disorder": False},
    {"name": "fake ttl=12 + midhost",               "fake": True,  "ttl": 12, "count": 1, "mode": "midhost",     "disorder": False},
    {"name": "fake ttl=4 x2 + split2",              "fake": True,  "ttl": 4,  "count": 2, "mode": "split2",      "disorder": False},
    {"name": "fake ttl=3 x2 + snibefore + disorder", "fake": True, "ttl": 3,  "count": 2, "mode": "snibefore",   "disorder": True},
    {"name": "split midhost (без фейков)",          "fake": False,             "mode": "midhost",     "disorder": False},
    {"name": "split2 + disorder (без фейков)",      "fake": False,             "mode": "split2",      "disorder": True},
    {"name": "split afterheader (без фейков)",      "fake": False,             "mode": "afterheader", "disorder": False},
    {"name": "fake ttl=32 + midhost",               "fake": True,  "ttl": 32, "count": 1, "mode": "midhost",     "disorder": False},
)

FAILS_TO_SWITCH = 2      # подряд идущих RST-фэйлов до смены стратегии
SUCCS_TO_BACK = 15       # подряд успехов до пробы более быстрой стратегии


def build_filter(dns_fix: bool) -> str:
    udp_ports = "udp.DstPort == 443 or udp.DstPort == 53" if dns_fix else "udp.DstPort == 443"
    return (
        "(outbound and not loopback and (tcp and (tcp.DstPort == 443 or tcp.DstPort == 80)"
        f" or udp and ({udp_ports})))"
        " or (inbound and tcp and tcp.SrcPort == 443 and not loopback)"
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


def fix_ip_csum(pkt: bytearray, ihl: int) -> None:
    pkt[10:12] = b"\x00\x00"
    pkt[10:12] = _csum(bytes(pkt[:ihl])).to_bytes(2, "big")


def fix_tcp_csum(pkt: bytearray, ihl: int) -> None:
    tcp_len = int.from_bytes(pkt[2:4], "big") - ihl
    pkt[ihl + 16:ihl + 18] = b"\x00\x00"
    pseudo = bytes(pkt[12:20]) + b"\x00" + bytes([pkt[9]]) + tcp_len.to_bytes(2, "big")
    pkt[ihl + 16:ihl + 18] = _csum(
        pseudo + bytes(pkt[ihl:ihl + tcp_len])
    ).to_bytes(2, "big")


def fix_checksums(pkt: bytearray, ihl: int) -> None:
    fix_ip_csum(pkt, ihl)
    fix_tcp_csum(pkt, ihl)


# ----------------------------- разбор пакетов --------------------------------


class Pkt:
    __slots__ = ("proto", "sport", "dport", "seq", "flags", "ihl", "payload_off",
                 "payload", "src", "dst")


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
    p.src = socket.inet_ntoa(data[12:16])
    p.dst = socket.inet_ntoa(data[16:20])
    if proto == 17:
        if len(data) < ihl + 8:
            return None
        p.payload_off = ihl + 8
        p.sport = int.from_bytes(data[ihl:ihl + 2], "big")
        p.dport = int.from_bytes(data[ihl + 2:ihl + 4], "big")
        p.seq = 0
        p.flags = 0
    else:
        tcp = data[ihl:]
        doff = (tcp[12] >> 4) * 4
        if doff < 20 or ihl + doff > len(data):
            return None
        p.payload_off = ihl + doff
        p.sport = int.from_bytes(tcp[0:2], "big")
        p.dport = int.from_bytes(tcp[2:4], "big")
        p.seq = int.from_bytes(tcp[4:8], "big")
        p.flags = tcp[13]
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


# ----------------------------- DNS -------------------------------------------


def parse_dns_query(payload: bytes):
    """UDP-payload DNS-запроса → (txid, qname, qtype, qend) | None."""
    try:
        if len(payload) < 17:
            return None
        flags = int.from_bytes(payload[2:4], "big")
        if flags & 0x8000:                      # это ответ, не запрос
            return None
        if int.from_bytes(payload[4:6], "big") != 1:   # ровно один Question
            return None
        q = 12
        labels = []
        while True:
            ln = payload[q]
            if ln == 0:
                q += 1
                break
            if ln & 0xC0:                       # сжатие в запросе не бывает
                return None
            q += 1
            if q + ln > len(payload):
                return None
            labels.append(payload[q:q + ln].decode("ascii", "replace").lower())
            q += ln
            if len(labels) > 20:
                return None
        if q + 4 > len(payload):
            return None
        qtype = int.from_bytes(payload[q:q + 2], "big")
        qend = q + 4                            # + qclass
        return int.from_bytes(payload[0:2], "big"), ".".join(labels), qtype, qend
    except IndexError:
        return None


def build_dns_response(query_payload: bytes, qend: int, ips) -> bytes:
    """Ответ DNS на базе вопроса из запроса. ips=[] → пустой успешный ответ."""
    an = b"\x00\x00" if not ips else len(ips).to_bytes(2, "big")
    msg = bytearray(query_payload[0:2]                       # txid как в запросе
                    + b"\x81\x80"                            # QR|RD|RA, rcode 0
                    + b"\x00\x01" + an + b"\x00\x00" + b"\x00\x00"
                    + query_payload[12:qend])                # секция Question
    for ip in ips:
        msg += (b"\xc0\x0c"                                  # указатель на QNAME
                + b"\x00\x01" + b"\x00\x01"                  # type A, class IN
                + (60).to_bytes(4, "big")                    # TTL
                + b"\x00\x04" + socket.inet_aton(ip))
    return bytes(msg)


def build_dns_reply_packet(query_pkt: bytes, p: Pkt, dns_msg: bytes) -> bytes:
    """Подмена ответа: якобы от того резолвера, которому ушёл запрос."""
    udp = struct.pack(">HHHH", 53, p.sport, 8 + len(dns_msg), 0) + dns_msg
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0x1234, 0x4000,
                     64, 17, 0, socket.inet_aton(p.dst), socket.inet_aton(p.src))
    pkt = bytearray(ip + udp)
    fix_ip_csum(pkt, 20)        # UDP checksum 0 допустим в IPv4
    return bytes(pkt)


class DohResolver:
    """DoH-кэш A-записей целевых доменов; загрузка в фоновом потоке."""

    RESOLVERS = (
        "https://1.1.1.1/dns-query?name={n}&type=A",
        "https://dns.google/resolve?name={n}&type=A",
    )

    def __init__(self):
        self.lock = threading.Lock()
        self.cache = {}         # name → (expire_ts, [ipv4,...])
        self.pending = set()    # имена, ожидающие фоновой загрузки

    def get(self, name: str):
        with self.lock:
            e = self.cache.get(name)
            if e and e[0] > time.time():
                return e[1]
        return None

    def fresh(self, name: str) -> bool:
        with self.lock:
            e = self.cache.get(name)
        return bool(e and e[0] > time.time())

    def request(self, name: str) -> None:
        with self.lock:
            if name not in self.cache:
                self.pending.add(name)

    def pending_names(self):
        with self.lock:
            return set(self.pending)

    def fetch(self, name: str) -> None:
        ips = []
        for tpl in self.RESOLVERS:
            try:
                req = urllib.request.Request(
                    tpl.format(n=name), headers={"Accept": "application/dns-json"})
                raw = urllib.request.urlopen(req, timeout=10,
                                             context=ssl.create_default_context()).read()
                data = json.loads(raw.decode("utf-8", "replace"))
                if int(data.get("Status", -1)) == 0:
                    for a in data.get("Answer") or []:
                        if int(a.get("type", 0)) == 1:
                            try:
                                socket.inet_aton(a["data"])
                                ips.append(a["data"])
                            except (OSError, KeyError):
                                pass
                    break
            except Exception:  # noqa: BLE001 — пробуем следующий резолвер
                continue
        ttl = 300 if ips else 60
        with self.lock:
            self.cache[name] = (time.time() + ttl, ips)
            self.pending.discard(name)

    def refresher(self, domains_getter, stop_evt: threading.Event) -> None:
        while not stop_evt.wait(60):
            try:
                names = set(domains_getter()) | self.pending_names()
                for n in sorted(names):
                    if not self.fresh(n):
                        self.fetch(n)
            except Exception:  # noqa: BLE001 — фоновая служба не должна падать
                continue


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
    if mode == "midhost":            # разрез посередине SNI/Host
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


def acquire_single_instance():
    """Именованный мьютекс: второй экземпляр перехватывает те же пакеты и рвёт TCP."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    ctypes.set_last_error(0)
    h = k32.CreateMutexW(None, True, "Global\\rkn_dpi_bypass_singleton")
    if not h:
        return None
    if ctypes.get_last_error() == 183:      # ERROR_ALREADY_EXISTS
        k32.CloseHandle(h)
        return None
    return h


# ----------------------------- основной движок -------------------------------


class Runner:
    def __init__(self, args):
        self.domains = load_domains(args.domains)
        if not self.domains:
            raise SystemExit("[!] Список доменов пуст")
        self.dlock = threading.Lock()
        self.domains_path = args.domains
        self.resolver = DohResolver()
        self.auto = not args.no_auto
        self.strategies = STRATEGIES
        self.idx = min(args.strat, len(STRATEGIES) - 1) if args.strat is not None else 0
        self.consec_fail = 0
        self.consec_ok = 0
        self.flows = {}                     # (server_ip, local_port) → rec
        self.fake_host = args.fake_host
        self.quic_drop = not args.no_quic_drop
        self.stop_evt = threading.Event()

    # ----- домены (живая перезагрузка) -----
    def get_domains(self):
        with self.dlock:
            return set(self.domains)

    def maybe_reload_domains(self) -> None:
        try:
            fresh = load_domains(self.domains_path)
        except Exception:  # noqa: BLE001
            return
        with self.dlock:
            if fresh != self.domains:
                self.domains = fresh
                print(f"[домены] список перечитан: {len(fresh)} шт.", flush=True)

    # ----- лестница стратегий -----
    def on_fail(self, rec: dict) -> None:
        if rec.get("ok"):
            return
        if not self.auto or rec["strategy"] != self.idx:
            return
        self.consec_fail += 1
        if self.consec_fail >= FAILS_TO_SWITCH and self.idx < len(self.strategies) - 1:
            self.idx += 1
            self.consec_fail = 0
            self.consec_ok = 0
            print(f"[авто] RST x{FAILS_TO_SWITCH} → стратегия {self.idx}: "
                  f"{self.strategies[self.idx]['name']}", flush=True)

    def on_success(self, rec: dict) -> None:
        if not self.auto or rec["strategy"] != self.idx:
            return
        self.consec_fail = 0
        self.consec_ok += 1
        if self.idx > 0 and self.consec_ok >= SUCCS_TO_BACK:
            self.idx -= 1
            self.consec_ok = 0
            print(f"[авто] стабильный успех → возврат на стратегию {self.idx}: "
                  f"{self.strategies[self.idx]['name']}", flush=True)

    # ----- обработка пакета: → (drop_original: bool, sends: list[bytes]) -----
    def process(self, data: bytes, outbound: bool = True):
        p = parse_packet(data)
        if p is None:
            return False, []
        if p.proto == 17:
            if outbound and p.dport == 53:
                return self.handle_dns(data, p)
            if outbound and p.dport == 443:
                return (True, []) if self.quic_drop else (False, [])
            return False, []
        if outbound:
            if not p.payload:
                return False, []
            if p.dport == 443:
                sni = find_sni(p.payload)
                if sni is None:
                    return False, []
                host, ro, rl = sni
                if not host_matches(host, self.get_domains()):
                    return False, []
                rec = self.track(p)
                return self.desync(data, p, ro, rl, self.strategies[rec["strategy"]])
            if p.dport == 80:
                span = http_host_span(p.payload)
                if span is None:
                    return False, []
                vs, vl = span
                host = p.payload[vs:vs + vl].decode("ascii", "replace").lower().rstrip(".")
                if not host_matches(host, self.get_domains()):
                    return False, []
                rec = self.track(p)
                return self.desync(data, p, vs, vl, self.strategies[rec["strategy"]])
            return False, []
        # входящий TCP/443: следим за исходом десинка (RST = фэйл, данные = успех)
        if p.sport == 443:
            rec = self.flows.get((p.src, p.dport))
            if rec is not None:
                if p.flags & 0x04:                    # RST
                    self.on_fail(rec)
                elif p.payload and not rec.get("ok"):
                    rec["ok"] = True
                    self.on_success(rec)
        return False, []

    def track(self, p: Pkt) -> dict:
        key = (p.dst, p.sport)
        rec = self.flows.get(key)
        if rec is None:
            rec = {"strategy": self.idx, "ok": False, "t": time.time()}
            self.flows[key] = rec
            if len(self.flows) > 8192:                # защита от разрастания
                cutoff = time.time() - 600
                self.flows = {k: v for k, v in self.flows.items() if v["t"] > cutoff}
        rec["t"] = time.time()
        return rec

    def desync(self, data: bytes, p: Pkt, start: int, ln: int, s: dict):
        sends = []
        if s.get("fake"):
            for _ in range(s.get("count", 1)):
                sends.append(build_fake(data, p, p.payload_off + start, ln,
                                        self.fake_host, s["ttl"]))
        if s["mode"] != "none":
            k = split_point(s["mode"], start, ln, len(p.payload))
            if k and 0 < k < len(p.payload):
                a, b = build_split(data, p, k)
                sends += ([b, a] if s["disorder"] else [a, b])
                return True, sends      # оригинал дропнут, летят только A и B
        return False, sends             # только фейки, оригинал уходит следом

    def handle_dns(self, data: bytes, p: Pkt):
        q = parse_dns_query(p.payload)
        if q is None:
            return False, []
        _txid, name, qtype, qend = q
        if qtype not in (1, 28):                       # интересуют A и AAAA
            return False, []
        if not host_matches(name, self.get_domains()):
            return False, []
        ips = self.resolver.get(name)
        if ips is None:                                # кэш ещё не готов — не мешаем
            self.resolver.request(name)
            return False, []
        if qtype == 28:                                # AAAA → пустой успех: браузер
            dns_msg = build_dns_response(p.payload, qend, [])   # уйдёт на A/IPv4
        else:
            if not ips:
                return False, []
            dns_msg = build_dns_response(p.payload, qend, ips[:4])
        return True, [build_dns_reply_packet(data, p, dns_msg)]

    # ----- цикл -----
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
        stats = {"total": 0, "fake": 0, "split": 0, "drop": 0, "dns": 0, "err": 0}
        last = time.time()
        print("[*] Перехват активен. Открывай сайт; статистика каждые 10 сек.", flush=True)
        while True:
            if not wd.WinDivertRecv(h, buf, 0xFFFF, ctypes.byref(n), addr):
                raise SystemExit(f"[!] WinDivertRecv error {ctypes.get_last_error()}")
            flags = int.from_bytes(addr.raw[8:12], "little")
            outbound = bool((flags >> 17) & 1)
            data = buf.raw[:n.value]
            stats["total"] += 1
            try:
                drop, sends = self.process(data, outbound)
            except Exception:  # noqa: BLE001 — при сбое парсинга не ломаем трафик
                stats["err"] += 1
                drop, sends = False, []
            for s in sends:
                self.send_one(wd, h, s, addr, stats)
            if not drop:
                self.send_one(wd, h, data, addr, stats)
            if drop and len(sends) >= 2:
                stats["split"] += 1
            elif drop and len(sends) == 1:
                stats["dns"] += 1        # DNS-ответ подменён
            elif drop:
                stats["drop"] += 1       # QUIC
            elif sends:
                stats["fake"] += 1
            now = time.time()
            if now - last >= 10:
                last = now
                self.maybe_reload_domains()
                self.flows = {k: v for k, v in self.flows.items()
                              if now - v["t"] < 600}
                print(f"[стат] пакетов={stats['total']} fake={stats['fake']} "
                      f"split={stats['split']} dns-fix={stats['dns']} "
                      f"quic-drop={stats['drop']} ошибки={stats['err']} "
                      f"| стратегия {self.idx}: {self.strategies[self.idx]['name']}",
                      flush=True)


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


def _ip4(s: str) -> bytes:
    return bytes(int(x) for x in s.split("."))


def _wrap_ip_tcp(payload: bytes, dport: int = 443, seq: int = 1000, sport: int = 55555,
                 flags: int = 0x18, src: str = "192.168.1.10", dst: str = "93.184.216.34") -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 0xFFFF, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0x1234,
                     0x4000, 64, 6, 0, _ip4(src), _ip4(dst))
    pkt = bytearray(ip + tcp + payload)
    fix_checksums(pkt, 20)
    return bytes(pkt)


def _wrap_ip_udp(payload: bytes, dport: int = 443, sport: int = 5353,
                 src: str = "192.168.1.10", dst: str = "93.184.216.34") -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(payload), 0x1235,
                     0x4000, 64, 17, 0, _ip4(src), _ip4(dst))
    pkt = bytearray(ip + udp + payload)
    fix_ip_csum(pkt, 20)
    return bytes(pkt)


def _dns_query(name: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    labels = b"".join(bytes([len(l)]) + l.encode() for l in name.split("."))
    return (txid.to_bytes(2, "big") + b"\x01\x00" + b"\x00\x01" + b"\x00\x00"
            + b"\x00\x00" + b"\x00\x00" + labels + b"\x00"
            + qtype.to_bytes(2, "big") + b"\x00\x01")


def _verify_ip_csum(pkt: bytes, ihl: int) -> bool:
    zeroed = bytearray(pkt[:ihl])
    zeroed[10:12] = b"\x00\x00"
    return _csum(bytes(zeroed)) == int.from_bytes(pkt[10:12], "big")


def _verify_tcp(pkt: bytes) -> bool:
    ihl = (pkt[0] & 0x0F) * 4
    zeroed = bytearray(pkt)
    zeroed[ihl + 16:ihl + 18] = b"\x00\x00"
    tcp_len = int.from_bytes(pkt[2:4], "big") - ihl
    pseudo = bytes(pkt[12:20]) + b"\x00" + bytes([pkt[9]]) + tcp_len.to_bytes(2, "big")
    return _csum(pseudo + bytes(zeroed[ihl:])) == int.from_bytes(pkt[ihl + 16:ihl + 18], "big")


def _mk_runner():
    r = Runner.__new__(Runner)
    r.domains = {"rutracker.org"}
    r.dlock = threading.Lock()
    r.domains_path = ""
    r.resolver = DohResolver()
    r.auto = True
    r.strategies = STRATEGIES
    r.idx, r.consec_fail, r.consec_ok = 0, 0, 0
    r.flows = {}
    r.fake_host = FAKE_HOST_DEFAULT
    r.quic_drop = True
    return r


def selftest() -> int:
    ok = True

    def check(name, cond):
        nonlocal ok
        print(f"  [{'OK' if cond else 'FAIL'}] {name}", flush=True)
        ok = ok and bool(cond)

    check("filter: скобки/строка", build_filter(True).count("(") == build_filter(True).count(")"))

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
    check("fake: ttl=6", pkt[8] == 64 and fake[8] == 6)
    check("fake: ip csum", _verify_ip_csum(fake, 20))
    check("fake: tcp csum", _verify_tcp(fake))
    check("fake: fake-host записан", FAKE_HOST_DEFAULT[:rl].encode() in fake[p.payload_off:])

    k = split_point("midhost", ro, rl, len(pay))
    a, b = build_split(pkt, p, k)
    pa, pb = parse_packet(a), parse_packet(b)
    check("split: payload A+B == payload оригинала",
          pa is not None and pb is not None and pa.payload + pb.payload == pay)
    check("split: seq B = seq + k", int.from_bytes(b[20 + 4:20 + 8], "big") == 1000 + k)
    check("split: ip csum A/B", _verify_ip_csum(a, 20) and _verify_ip_csum(b, 20))

    r = _mk_runner()
    drop, sends = r.process(pkt, outbound=True)
    check("desync: оригинал дропнут, 3 пакета (fake + A + B)",
          drop is True and len(sends) == 3)
    check("desync: поток записан", ("93.184.216.34", 55555) in r.flows)

    other = _wrap_ip_tcp(_ch_payload(b"example.com"))
    check("чужой SNI проходит насквозь", r.process(other, outbound=True) == (False, []))

    http = (b"GET /forum/index.php HTTP/1.1\r\nHost: rutracker.org\r\n"
            b"User-Agent: t\r\n\r\n")
    drop, sends = r.process(_wrap_ip_tcp(http, dport=80), outbound=True)
    check("http: host найден и десинк применён", drop is True and len(sends) == 3)

    check("quic: udp/443 дропается",
          r.process(_wrap_ip_udp(b"\x00" * 16), outbound=True) == (True, []))

    # --- DNS-фикс ---
    r2 = _mk_runner()
    q = _dns_query("rutracker.org")
    check("dns: запрос парсится",
          parse_dns_query(q) == (0x1234, "rutracker.org", 1, 31))
    check("dns: чужой домен пропускается",
          r2.process(_wrap_ip_udp(_dns_query("example.com"), dport=53), outbound=True)
          == (False, []))
    check("dns: кэш не готов → пропустить, пометить",
          r2.process(_wrap_ip_udp(q, dport=53), outbound=True) == (False, [])
          and "rutracker.org" in r2.resolver.pending)
    r2.resolver.cache["rutracker.org"] = (time.time() + 300, ["93.184.216.34"])
    drop, sends = r2.process(_wrap_ip_udp(q, dport=53), outbound=True)
    rp = parse_packet(sends[0]) if drop and sends else None
    check("dns: ответ подменён от адреса резолвера",
          drop is True and rp is not None and rp.sport == 53 and rp.dport == 5353
          and rp.src == "93.184.216.34")
    dns_msg = rp.payload
    check("dns: txid/QR/ancount",
          dns_msg[0:2] == q[0:2] and dns_msg[2] & 0x80
          and int.from_bytes(dns_msg[6:8], "big") == 1)
    check("dns: A-запись в ответе", b"\x5d\xb8\xd8\x22" in dns_msg)
    aaaa = _dns_query("rutracker.org", qtype=28)
    drop, sends = r2.process(_wrap_ip_udp(aaaa, dport=53), outbound=True)
    check("dns: AAAA → пустой успешный ответ",
          drop is True and sends and int.from_bytes(sends[0][34:36], "big") == 0)

    # --- адаптивная лестница: RST x2 → следующая стратегия ---
    r3 = _mk_runner()
    r3.process(_wrap_ip_tcp(pay), outbound=True)
    rst = _wrap_ip_tcp(b"", dport=55555, sport=443, flags=0x04,
                       src="93.184.216.34", dst="192.168.1.10")
    r3.process(rst, outbound=False)
    check("лестница: один RST не переключает", r3.idx == 0)
    r3.process(rst, outbound=False)
    check("лестница: два RST → стратегия 1", r3.idx == 1)
    data_pkt = _wrap_ip_tcp(b"\x17\x03\x03\x00\x05hello", dport=55555, sport=443,
                            src="93.184.216.34", dst="192.168.1.10")
    r3.process(data_pkt, outbound=False)
    check("лестница: успех по стратег.1 не падает дальше", r3.idx == 1)

    print("\nselftest:", "PASSED" if ok else "FAILED", flush=True)
    return 0 if ok else 1


# ----------------------------- main ------------------------------------------


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def parse_args():
    ap = argparse.ArgumentParser(
        description="Локальный обход SNI/Host-DPI-блокировок (Windows, WinDivert)")
    ap.add_argument("--ttl", type=int, default=None,
                    help="TTL фейк-пакета (перекрывает лестницу; 3..16)")
    ap.add_argument("--mode", default=None,
                    choices=["midhost", "snibefore", "split2", "afterheader", "none"],
                    help="точка разреза ClientHello (перекрывает лестницу)")
    ap.add_argument("--disorder", action="store_true",
                    help="обратный порядок сегментов (перекрывает лестницу)")
    ap.add_argument("--no-fake", action="store_true", help="отключить фейк-пакеты")
    ap.add_argument("--fake-host", default=FAKE_HOST_DEFAULT,
                    help="SNI, подставляемый в фейк (дефолт www.wikipedia.org)")
    ap.add_argument("--fake-count", type=int, default=None, help="число фейков")
    ap.add_argument("--no-auto", action="store_true",
                    help="отключить авто-перебор стратегий")
    ap.add_argument("--strat", type=int, default=None, metavar="N",
                    help="зафиксировать стратегию лестницы N (0-7)")
    ap.add_argument("--no-quic-drop", action="store_true",
                    help="не дропать UDP/443 (QUIC)")
    ap.add_argument("--no-dns-fix", action="store_true",
                    help="не перехватывать DNS целевых доменов")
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

    mutex = acquire_single_instance()
    if mutex is None:
        print("[!] Уже запущен другой экземпляр — два перехватчика рвут трафик. "
              "Закрой предыдущее окно (или перезагрузи ПК).")
        return 1
    if not is_admin():
        print("[!] Нужны права администратора. Запускай start.cmd "
              "или консоль от администратора.")
        return 1
    ensure_windivert(BASE)

    r = Runner(args)
    # ручные флаги перекрывают лестницу: строим фиксированную стратегию
    if args.ttl is not None or args.mode is not None or args.disorder or args.no_fake \
            or args.fake_count is not None:
        r.auto = False
        r.idx = 0
        r.strategies = ({"name": "ручная стратегия",
                         "fake": not args.no_fake,
                         "ttl": args.ttl if args.ttl is not None else 6,
                         "count": args.fake_count if args.fake_count is not None else 1,
                         "mode": args.mode if args.mode is not None else "midhost",
                         "disorder": args.disorder},)
        r.idx = 0

    print(f"[*] rkn_dpi_bypass v{VERSION}")
    print(f"[*] Домены ({len(r.domains)}): " + ", ".join(sorted(r.domains)))
    print(f"[*] Режим: {'авто-лестница' if r.auto else 'фиксированная стратегия'}; "
          f"текущая {r.idx}: {r.strategies[r.idx]['name']}; "
          f"fake-host={r.fake_host}; "
          f"quic-drop={'on' if r.quic_drop else 'off'}; "
          f"dns-fix={'on' if not args.no_dns_fix else 'off'}")

    if not args.no_dns_fix:
        threading.Thread(target=r.resolver.refresher,
                         args=(r.get_domains, r.stop_evt), daemon=True).start()

    wd = load_windivert(os.path.join(BASE, "WinDivert.dll"))
    h = open_handle(wd, build_filter(not args.no_dns_fix))
    try:
        r.run(wd, h)
    except KeyboardInterrupt:
        pass
    finally:
        r.stop_evt.set()
        wd.WinDivertClose(h)
    print("[*] Остановлено.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
