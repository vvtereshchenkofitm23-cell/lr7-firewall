"""fwctl.py — консольна утиліта керування брандмауером через Admin API.

Приклади:
  python fwctl.py list
  python fwctl.py add --action deny --dst-ip 203.0.113.5/32 --dst-port 80 --proto TCP --priority 10 --comment "блок вузла"
  python fwctl.py disable 1
  python fwctl.py enable 1
  python fwctl.py delete 1
  python fwctl.py conflicts
  python fwctl.py reload
"""
import argparse
import json
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8081"


def api(method, path, payload=None):
    url = BASE + path
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")
    except urllib.error.URLError as e:
        print(f"Помилка з'єднання з Admin API ({BASE}): {e.reason}", file=sys.stderr)
        sys.exit(2)


def fmt_rule(r):
    state = "on " if r.get("enabled", True) else "off"
    cmt = f"  // {r['comment']}" if r.get("comment") else ""
    return (f"#{r['id']:<3} prio={r['priority']:<4} {state} {r['action'].upper():<5} "
            f"{r['proto']:<3} src={r['src_ip_cidr']}:{r['src_port'] or '*'} "
            f"dst={r['dst_ip_cidr']}:{r['dst_port'] or '*'}{cmt}")


def cmd_list(_):
    _, rules = api("GET", "/rules")
    if not rules:
        print("(правил немає)")
        return
    print(f"Таблиця правил ({len(rules)}):")
    for r in rules:
        print("  " + fmt_rule(r))


def cmd_add(a):
    payload = {"action": a.action, "src_ip_cidr": a.src_ip, "dst_ip_cidr": a.dst_ip,
               "src_port": a.src_port, "dst_port": a.dst_port, "proto": a.proto,
               "priority": a.priority, "enabled": not a.disabled, "comment": a.comment}
    code, res = api("POST", "/rules", payload)
    if code == 409 or (isinstance(res, dict) and res.get("error")):
        print(f"Відхилено: {res.get('error')} (конфлікт із правилом #{res.get('existing_id')})")
        sys.exit(1)
    msg = f"Правило додано з id = {res['id']}"
    if res.get("warning"):
        msg += f"  [попередження: {res['warning']}; існуюче #{res.get('existing_id')}; переможе #{res.get('winner_id')}]"
    print(msg)


def cmd_delete(a):
    code, res = api("DELETE", f"/rules/{a.id}")
    print("Видалено" if res and res.get("ok") else "Правило не знайдено")


def _toggle(rid, enabled):
    code, res = api("PATCH", f"/rules/{rid}", {"enabled": enabled})
    if res and res.get("ok"):
        print(("Увімкнено" if enabled else "Вимкнено") + f" правило #{rid}")
    else:
        print("Правило не знайдено")


def cmd_enable(a):
    _toggle(a.id, True)


def cmd_disable(a):
    _toggle(a.id, False)


def cmd_conflicts(_):
    _, res = api("GET", "/conflicts")
    if not res:
        print("Конфліктів не виявлено.")
        return
    print(f"Виявлено конфліктів/перекриттів: {len(res)}")
    for c in res:
        if c.get("ambiguous"):
            print(f"  правила #{c['a']} та #{c['b']}: НЕОДНОЗНАЧНО (однаковий пріоритет)")
        else:
            print(f"  правила #{c['a']} та #{c['b']}: переможець #{c['winner']} (ambiguous = false)")


def cmd_reload(_):
    api("POST", "/reload")
    print("Конфігурацію перезавантажено")


def build_parser():
    p = argparse.ArgumentParser(description="Керування програмним брандмауером")
    p.add_argument("--base", default=BASE, help="адреса Admin API")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="показати таблицю правил").set_defaults(func=cmd_list)

    pa = sub.add_parser("add", help="додати правило")
    pa.add_argument("--action", choices=["allow", "deny"], default="deny")
    pa.add_argument("--src-ip", dest="src_ip", default="0.0.0.0/0")
    pa.add_argument("--dst-ip", dest="dst_ip", default="0.0.0.0/0")
    pa.add_argument("--src-port", dest="src_port", type=int, default=0)
    pa.add_argument("--dst-port", dest="dst_port", type=int, default=0)
    pa.add_argument("--proto", choices=["TCP", "UDP"], default="TCP")
    pa.add_argument("--priority", type=int, default=100)
    pa.add_argument("--comment", default="")
    pa.add_argument("--disabled", action="store_true")
    pa.set_defaults(func=cmd_add)

    pd = sub.add_parser("delete", help="видалити правило за id")
    pd.add_argument("id", type=int)
    pd.set_defaults(func=cmd_delete)

    pe = sub.add_parser("enable", help="увімкнути правило")
    pe.add_argument("id", type=int)
    pe.set_defaults(func=cmd_enable)

    px = sub.add_parser("disable", help="вимкнути правило")
    px.add_argument("id", type=int)
    px.set_defaults(func=cmd_disable)

    sub.add_parser("conflicts", help="аналіз конфліктів правил").set_defaults(func=cmd_conflicts)
    sub.add_parser("reload", help="перезавантажити config.json").set_defaults(func=cmd_reload)
    return p


def main():
    args = build_parser().parse_args()
    global BASE
    BASE = args.base
    args.func(args)


if __name__ == "__main__":
    main()
