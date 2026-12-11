"""demo_target.py — локальні цільові сервіси для демонстрації брандмауера.

Запускає:
  * HTTP-сервер на 127.0.0.1:9000 (ціль TCP-проксі брандмауера);
  * UDP-echo-сервер на 127.0.0.1:9053 (ціль UDP-проксі брандмауера).

Це дає змогу повністю відтворити фільтрацію TCP і UDP на одному хості без
зовнішньої мережі. У реальному сценарії target_host/target_port у config.json
вказують на справжній сервіс.
"""
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class Demo(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"Demo target web server: HELLO from 127.0.0.1:9000\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def udp_echo(host="127.0.0.1", port=9053):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, port))
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(b"ECHO:" + data, addr)


if __name__ == "__main__":
    threading.Thread(target=udp_echo, daemon=True).start()
    print("Demo HTTP  -> 127.0.0.1:9000")
    print("Demo UDP   -> 127.0.0.1:9053 (echo)")
    HTTPServer(("127.0.0.1", 9000), Demo).serve_forever()
