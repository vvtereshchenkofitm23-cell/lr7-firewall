"""analyze_logs.py — перегляд, пошук і зведена статистика журналу подій брандмауера.

Приклади:
  python analyze_logs.py                       # зведена статистика
  python analyze_logs.py --last 5              # останні 5 подій
  python analyze_logs.py --action deny         # лише відхилені пакети
  python analyze_logs.py --src 203.0.113.5     # за джерелом
  python analyze_logs.py --proto TCP --action deny
  python analyze_logs.py --reason блок         # пошук за текстом причини
  python analyze_logs.py --event admin         # дії адміністратора
"""
import argparse
import collections
import json
import os
import sys


def load(path):
    if not os.path.exists(path):
        print(f"Журнал {path} не знайдено.", file=sys.stderr)
        sys.exit(1)
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def match(e, a):
    if a.event and a.event not in e.get("event", ""):
        return False
    if a.action and e.get("action") != a.action:
        return False
    if a.proto and e.get("proto", "").upper() != a.proto.upper():
        return False
    if a.src and a.src not in str(e.get("src_ip", "")):
        return False
    if a.dst and a.dst not in str(e.get("dst_ip", "")):
        return False
    if a.rule is not None and e.get("rule_id") != a.rule:
        return False
    if a.reason and a.reason.lower() not in str(e.get("reason", "")).lower():
        return False
    return True


def show(e):
    t = e.get("time", "")
    ev = e.get("event", "")
    if ev in ("tcp.connect", "udp.packet"):
        print(f"[{t}] {ev:<12} {e.get('proto','')}  "
              f"{e.get('src_ip','')}:{e.get('src_port','')} -> "
              f"{e.get('dst_ip','')}:{e.get('dst_port','')}  "
              f"{str(e.get('action','')).upper()}  (rule #{e.get('rule_id',0)})")
        print(f"             причина: {e.get('reason','')}")
    else:
        extra = e.get("reason", "")
        rid = f" rule #{e['rule_id']}" if "rule_id" in e else ""
        print(f"[{t}] {ev:<16}{rid}  {extra}")


def summary(events):
    by_event = collections.Counter(e["event"] for e in events)
    conns = [e for e in events if e.get("event") in ("tcp.connect", "udp.packet")]
    allow = [e for e in conns if e.get("action") == "allow"]
    deny = [e for e in conns if e.get("action") == "deny"]
    print(f"Усього подій: {len(events)}")
    print("За типом:")
    for k, v in sorted(by_event.items()):
        print(f"  {k:<20} {v}")
    print(f"\nЗ'єднань/пакетів: {len(conns)}  (allow: {len(allow)}, deny: {len(deny)})")
    if deny:
        by_rule = collections.Counter(e.get("rule_id") for e in deny)
        by_src = collections.Counter(e.get("src_ip") for e in deny)
        by_dport = collections.Counter(e.get("dst_port") for e in deny)
        print("Блокування за правилом:", dict(by_rule))
        print("Блокування за джерелом:", dict(by_src))
        print("Блокування за портом призначення:", dict(by_dport))
        times = [e.get("time") for e in deny if e.get("time")]
        if times:
            print(f"Перше блокування: {min(times)}   останнє: {max(times)}")


def main():
    ap = argparse.ArgumentParser(description="Аналіз журналу брандмауера")
    ap.add_argument("path", nargs="?", default="logs/events.jsonl")
    ap.add_argument("--last", type=int, help="показати останні N подій")
    ap.add_argument("--action", choices=["allow", "deny"])
    ap.add_argument("--proto", choices=["TCP", "UDP"])
    ap.add_argument("--src")
    ap.add_argument("--dst")
    ap.add_argument("--rule", type=int)
    ap.add_argument("--reason")
    ap.add_argument("--event")
    args = ap.parse_args()

    events = load(args.path)

    filters_used = any([args.action, args.proto, args.src, args.dst,
                        args.rule is not None, args.reason, args.event, args.last])

    if not filters_used:
        summary(events)
        return

    sel = [e for e in events if match(e, args)]
    if args.last:
        sel = sel[-args.last:]
    if not sel:
        print("Записів за заданими критеріями не знайдено.")
        return
    print(f"Знайдено записів: {len(sel)}")
    for e in sel:
        show(e)


if __name__ == "__main__":
    main()
