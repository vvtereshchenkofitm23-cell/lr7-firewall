"""udp_client.py — надсилає UDP-датаграму через брандмауер і показує результат.
Аналог curl для UDP у демонстрації фільтрації.

  python udp_client.py                      # на 127.0.0.1:5353
  python udp_client.py --host 127.0.0.1 --port 5353 --msg dns-test
"""
import argparse
import socket
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=5353)
ap.add_argument("--msg", default="dns-test")
ap.add_argument("--timeout", type=float, default=3.0)
a = ap.parse_args()

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(a.timeout)
s.sendto(a.msg.encode(), (a.host, a.port))
try:
    data, _ = s.recvfrom(65535)
    print(f"UDP відповідь: {data.decode(errors='replace')}  (пакет пропущено)")
except socket.timeout:
    print(f"UDP: відповіді немає (тайм-аут {a.timeout}s) — пакет заблоковано брандмауером")
    sys.exit(1)
