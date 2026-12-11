"""Програмний брандмауер (user-space TCP/UDP проксі) з таблицею правил,
журналюванням подій та Admin API для динамічного керування.

ЛР №7. Автор: Терещенко В. В., група БІКСб-12340.д.
"""
import argparse
import ipaddress
import json
import os
import selectors
import socket
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import List, Optional

# Шлях до журналу; може бути перевизначений із config.json.
LOG_PATH = "logs/events.jsonl"
_log_lock = threading.Lock()


def jlog(obj: dict) -> None:
    """Дописати одну подію в журнал (формат JSON Lines) з часовою міткою."""
    obj.setdefault("ts", time.time())
    obj.setdefault("time", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(obj["ts"])))
    os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
    line = json.dumps(obj, ensure_ascii=False)
    with _log_lock:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")


@dataclass(order=True)
class Rule:
    """Правило фільтрації. Сортується за (priority, id) — менше число = вищий пріоритет."""
    priority: int
    id: int = field(compare=True, default=0)
    action: str = field(compare=False, default="deny")        # 'allow' | 'deny'
    src_ip_cidr: str = field(compare=False, default="0.0.0.0/0")
    dst_ip_cidr: str = field(compare=False, default="0.0.0.0/0")
    src_port: int = field(compare=False, default=0)           # 0 = будь-який
    dst_port: int = field(compare=False, default=0)           # 0 = будь-який
    proto: str = field(compare=False, default="TCP")          # 'TCP' | 'UDP'
    enabled: bool = field(compare=False, default=True)
    comment: str = field(compare=False, default="")

    def matches(self, src_ip, dst_ip, src_port, dst_port, proto) -> bool:
        if not self.enabled:
            return False
        if self.proto.upper() != proto.upper():
            return False
        try:
            if ipaddress.ip_address(src_ip) not in ipaddress.ip_network(self.src_ip_cidr, strict=False):
                return False
            if ipaddress.ip_address(dst_ip) not in ipaddress.ip_network(self.dst_ip_cidr, strict=False):
                return False
        except Exception:
            return False
        if self.src_port and self.src_port != src_port:
            return False
        if self.dst_port and self.dst_port != dst_port:
            return False
        return True


def _nets_overlap(a: str, b: str) -> bool:
    try:
        na, nb = ipaddress.ip_network(a, strict=False), ipaddress.ip_network(b, strict=False)
        return na.overlaps(nb)
    except Exception:
        return False


def _ports_overlap(a: int, b: int) -> bool:
    # 0 означає «будь-який», тож перетинається з будь-чим.
    return a == 0 or b == 0 or a == b


def rules_overlap(x: "Rule", y: "Rule") -> bool:
    """Чи існує пакет, що підпадає під обидва правила одночасно."""
    if x.proto.upper() != y.proto.upper():
        return False
    return (_nets_overlap(x.src_ip_cidr, y.src_ip_cidr)
            and _nets_overlap(x.dst_ip_cidr, y.dst_ip_cidr)
            and _ports_overlap(x.src_port, y.src_port)
            and _ports_overlap(x.dst_port, y.dst_port))


def _same_conditions(x: "Rule", y: "Rule") -> bool:
    return (x.proto.upper() == y.proto.upper()
            and ipaddress.ip_network(x.src_ip_cidr, strict=False) == ipaddress.ip_network(y.src_ip_cidr, strict=False)
            and ipaddress.ip_network(x.dst_ip_cidr, strict=False) == ipaddress.ip_network(y.dst_ip_cidr, strict=False)
            and x.src_port == y.src_port and x.dst_port == y.dst_port)


class RuleSet:
    """Впорядкована таблиця правил з виявленням конфліктів."""

    def __init__(self, rules: Optional[List[Rule]] = None):
        self.rules: List[Rule] = sorted(rules or [])
        self.next_id = max((r.id for r in self.rules), default=0) + 1

    def to_dict(self) -> list:
        return [r.__dict__ for r in self.rules]

    def check_conflict(self, r: "Rule"):
        """Повертає (статус, деталі) перед додаванням правила r.
        'ok' — немає конфлікту; 'reject' — додавати не можна; 'warn' — додати з попередженням.
        """
        for x in self.rules:
            if not x.enabled:
                continue
            same = False
            try:
                same = _same_conditions(x, r)
            except Exception:
                same = False
            if same:
                if x.action == r.action:
                    return "reject", {"reason": "duplicate_rule", "existing_id": x.id}
                if x.priority == r.priority:
                    return "reject", {"reason": "conflict_same_priority", "existing_id": x.id}
                return "warn", {"reason": "conflict_shadowed", "existing_id": x.id,
                                "winner_id": x.id if x.priority < r.priority else None}
            if rules_overlap(x, r) and x.action != r.action:
                if x.priority == r.priority:
                    return "reject", {"reason": "overlap_same_priority", "existing_id": x.id}
                return "warn", {"reason": "overlap_conflict", "existing_id": x.id,
                                "winner_id": x.id if x.priority < r.priority else r.id}
        return "ok", {}

    def add(self, r: "Rule"):
        status, info = self.check_conflict(r)
        if status == "reject":
            return {"error": info["reason"], "existing_id": info.get("existing_id"), "status": 409}
        r.id = self.next_id
        self.next_id += 1
        self.rules.append(r)
        self.rules.sort()
        out = {"id": r.id}
        if status == "warn":
            existing = next((x for x in self.rules if x.id == info.get("existing_id")), None)
            # переможець у зоні перекриття — правило з меншим числом пріоритету
            winner = r.id if (existing is None or r.priority < existing.priority) else existing.id
            out["warning"] = info["reason"]
            out["existing_id"] = info.get("existing_id")
            out["winner_id"] = winner
        return out

    def remove(self, rid: int) -> bool:
        before = len(self.rules)
        self.rules = [r for r in self.rules if r.id != rid]
        return len(self.rules) != before

    def update(self, rid: int, **kw) -> bool:
        for r in self.rules:
            if r.id == rid:
                for k, v in kw.items():
                    if hasattr(r, k):
                        setattr(r, k, v)
                self.rules.sort()
                return True
        return False

    def conflicts(self) -> list:
        """Знайти всі пари ввімкнених правил, що перекриваються з різними діями."""
        out = []
        active = [r for r in self.rules if r.enabled]
        for i in range(len(active)):
            for j in range(i + 1, len(active)):
                a, b = active[i], active[j]
                if rules_overlap(a, b) and a.action != b.action:
                    if a.priority == b.priority:
                        out.append({"a": a.id, "b": b.id, "winner": None, "ambiguous": True})
                    else:
                        win = a.id if a.priority < b.priority else b.id
                        out.append({"a": a.id, "b": b.id, "winner": win, "ambiguous": False})
        return out

    def decide(self, src_ip, dst_ip, src_port, dst_port, proto):
        """Рішення для пакета: (action, rule_id, reason)."""
        for r in self.rules:
            if r.matches(src_ip, dst_ip, src_port, dst_port, proto):
                tail = f": {r.comment}" if r.comment else ""
                reason = f"спрацювало правило #{r.id} ({r.action}, пріоритет {r.priority}){tail}"
                return r.action, r.id, reason
        return "allow", 0, "жодне правило не підійшло (політика за замовчуванням: allow)"


# ----------------------------- TCP проксі -----------------------------
def tcp_proxy(listen_host, listen_port, target_host, target_port, manager):
    sel = selectors.DefaultSelector()
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((listen_host, listen_port))
    ls.listen(128)
    ls.setblocking(False)
    sel.register(ls, selectors.EVENT_READ)

    def accept(sock):
        conn, addr = sock.accept()
        conn.setblocking(False)
        src_ip, src_port = addr[0], addr[1]
        try:
            dst_ip = socket.gethostbyname(target_host)
        except Exception:
            dst_ip = target_host
        dst_port = target_port
        action, rid, reason = manager.ruleset.decide(src_ip, dst_ip, src_port, dst_port, "TCP")
        jlog({"event": "tcp.connect", "proto": "TCP",
              "src_ip": src_ip, "src_port": src_port, "dst_ip": dst_ip, "dst_port": dst_port,
              "action": action, "rule_id": rid, "reason": reason})
        if action != "allow":
            conn.close()
            return
        try:
            upstream = socket.create_connection((target_host, target_port), timeout=5)
            upstream.setblocking(False)
        except Exception as e:
            jlog({"event": "tcp.error", "proto": "TCP", "src_ip": src_ip, "src_port": src_port,
                  "dst_ip": dst_ip, "dst_port": dst_port, "reason": f"помилка з'єднання з ціллю: {e}"})
            conn.close()
            return
        sel.register(conn, selectors.EVENT_READ, data=("c", upstream))
        sel.register(upstream, selectors.EVENT_READ, data=("u", conn))

    def forward(src, dst):
        try:
            data = src.recv(4096)
            if not data:
                for s in (src, dst):
                    try:
                        sel.unregister(s)
                    except Exception:
                        pass
                    s.close()
                return
            dst.sendall(data)
        except Exception:
            for s in (src, dst):
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass

    while True:
        for key, _ in sel.select(timeout=1):
            if key.fileobj is ls:
                accept(ls)
            else:
                _, peer = key.data
                forward(key.fileobj, peer)


# ----------------------------- UDP проксі -----------------------------
def udp_proxy(listen_host, listen_port, target_host, target_port, manager):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((listen_host, listen_port))
    while True:
        data, addr = sock.recvfrom(65535)
        src_ip, src_port = addr
        try:
            dst_ip = socket.gethostbyname(target_host)
        except Exception:
            dst_ip = target_host
        dst_port = target_port
        action, rid, reason = manager.ruleset.decide(src_ip, dst_ip, src_port, dst_port, "UDP")
        jlog({"event": "udp.packet", "proto": "UDP", "bytes": len(data),
              "src_ip": src_ip, "src_port": src_port, "dst_ip": dst_ip, "dst_port": dst_port,
              "action": action, "rule_id": rid, "reason": reason})
        if action != "allow":
            continue
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.settimeout(2)
            upstream.sendto(data, (dst_ip, dst_port))
            try:
                resp, _ = upstream.recvfrom(65535)
                sock.sendto(resp, addr)
            except socket.timeout:
                pass
            upstream.close()
        except Exception as e:
            jlog({"event": "udp.error", "proto": "UDP", "reason": f"помилка ретрансляції: {e}"})


# ----------------------------- Admin API -----------------------------
class Admin(BaseHTTPRequestHandler):
    manager = None  # заповнюється в main()

    def log_message(self, *a):  # вимкнути стандартний stderr-лог http.server
        pass

    def _json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        ln = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(ln) or b"{}")

    def do_GET(self):
        m = self.manager
        if self.path.startswith("/rules"):
            self._json(200, m.ruleset.to_dict())
        elif self.path.startswith("/conflicts"):
            self._json(200, m.ruleset.conflicts())
        else:
            self._json(404, {"error": "not_found"})

    def do_POST(self):
        m = self.manager
        if self.path.startswith("/rules"):
            body = self._read_body()
            try:
                r = Rule(priority=int(body.get("priority", 100)),
                         action=body.get("action", "deny"),
                         src_ip_cidr=body.get("src_ip_cidr", "0.0.0.0/0"),
                         dst_ip_cidr=body.get("dst_ip_cidr", "0.0.0.0/0"),
                         src_port=int(body.get("src_port", 0)),
                         dst_port=int(body.get("dst_port", 0)),
                         proto=body.get("proto", "TCP"),
                         enabled=bool(body.get("enabled", True)),
                         comment=body.get("comment", ""))
            except Exception as e:
                return self._json(400, {"error": "bad_rule", "detail": str(e)})
            res = m.ruleset.add(r)
            if "error" in res:
                jlog({"event": "admin.rule_rejected", "reason": res["error"],
                      "existing_id": res.get("existing_id"), "proto": r.proto,
                      "rule_action": r.action, "src_ip": r.src_ip_cidr, "dst_ip": r.dst_ip_cidr,
                      "dst_port": r.dst_port, "priority": r.priority})
                return self._json(res.get("status", 409), res)
            jlog({"event": "admin.rule_add", "rule_id": res["id"], "proto": r.proto,
                  "rule_action": r.action, "src_ip": r.src_ip_cidr, "dst_ip": r.dst_ip_cidr,
                  "dst_port": r.dst_port, "priority": r.priority, "comment": r.comment,
                  "reason": res.get("warning", "правило додано")})
            self._json(200, res)
        elif self.path.startswith("/reload"):
            m.load()
            jlog({"event": "admin.reload", "reason": "конфігурацію перезавантажено"})
            self._json(200, {"ok": True})
        else:
            self._json(404, {"error": "not_found"})

    def do_PATCH(self):
        m = self.manager
        if self.path.startswith("/rules/"):
            rid = int(self.path.rstrip("/").split("/")[-1])
            body = self._read_body()
            ok = m.ruleset.update(rid, **body)
            if ok:
                jlog({"event": "admin.rule_update", "rule_id": rid,
                      "reason": f"оновлено поля: {', '.join(body.keys())}"})
            self._json(200 if ok else 404, {"ok": ok})
        else:
            self._json(404, {"error": "not_found"})

    def do_DELETE(self):
        m = self.manager
        if self.path.startswith("/rules/"):
            rid = int(self.path.rstrip("/").split("/")[-1])
            ok = m.ruleset.remove(rid)
            if ok:
                jlog({"event": "admin.rule_delete", "rule_id": rid, "reason": "правило видалено"})
            self._json(200 if ok else 404, {"ok": ok})
        else:
            self._json(404, {"error": "not_found"})


class RuleManager:
    def __init__(self, path):
        self.path = path
        self.ruleset = RuleSet([])
        self.services = []
        self.admin = {"host": "127.0.0.1", "port": 8081}
        self.load()

    def load(self):
        cfg = json.load(open(self.path, "r", encoding="utf-8"))
        global LOG_PATH
        LOG_PATH = cfg.get("logging", {}).get("path", LOG_PATH)
        self.admin = cfg.get("admin", self.admin)
        base_rules = []
        for r in cfg.get("rules", []):
            base_rules.append(Rule(priority=r.get("priority", 100), id=r.get("id", 0),
                                   action=r.get("action", "deny"),
                                   src_ip_cidr=r.get("src_ip_cidr", "0.0.0.0/0"),
                                   dst_ip_cidr=r.get("dst_ip_cidr", "0.0.0.0/0"),
                                   src_port=r.get("src_port", 0), dst_port=r.get("dst_port", 0),
                                   proto=r.get("proto", "TCP"), enabled=r.get("enabled", True),
                                   comment=r.get("comment", "")))
        self.ruleset = RuleSet(base_rules)
        self.services = cfg.get("services", [])


def main():
    ap = argparse.ArgumentParser(description="Програмний брандмауер (TCP/UDP проксі)")
    ap.add_argument("--config", default="config.json")
    args = ap.parse_args()

    manager = RuleManager(args.config)
    Admin.manager = manager

    admin_host = manager.admin.get("host", "127.0.0.1")
    admin_port = manager.admin.get("port", 8081)
    admin = HTTPServer((admin_host, admin_port), Admin)
    threading.Thread(target=admin.serve_forever, daemon=True).start()

    for s in manager.services:
        target = (s["proto"], s["listen_host"], s["listen_port"], s["target_host"], s["target_port"], manager)
        fn = tcp_proxy if s.get("proto") == "TCP" else udp_proxy
        try:
            threading.Thread(target=fn, args=target[1:], daemon=True).start()
            print(f"  [+] {s['proto']} {s['listen_host']}:{s['listen_port']} -> {s['target_host']}:{s['target_port']}")
        except Exception as e:
            print(f"  [!] {s['proto']} {s['listen_host']}:{s['listen_port']} не запущено: {e}")

    print(f"Admin API:  http://{admin_host}:{admin_port}  (/rules, /conflicts, /reload)")
    print(f"Журнал:     {LOG_PATH}")
    print("Брандмауер працює. Ctrl+C для зупинки.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nЗупинка брандмауера.")


if __name__ == "__main__":
    main()
