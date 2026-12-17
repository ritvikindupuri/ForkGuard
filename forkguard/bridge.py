"""In-sandbox egress bridge (runs as the sandbox init process, PID 1 inside).

The sandbox has its own network namespace with only a loopback interface, so
it has no route to the internet. This bridge listens on 127.0.0.1:8888 inside
the sandbox and relays each connection to the host-side egress proxy over a
Unix socket that is bind-mounted into this sandbox only. It prefixes each
relayed connection with "FG1 <per-sandbox token>" so the proxy can
authenticate the sandbox.
"""

import os
import socket
import threading

LISTEN = ("127.0.0.1", int(os.environ.get("FG_BRIDGE_PORT", "8888")))
SOCK = "/run/fg/egress.sock"
TOKEN = os.environ["FG_PROXY_TOKEN"]


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s, how in ((dst, socket.SHUT_WR), (src, socket.SHUT_RD)):
            try:
                s.shutdown(how)
            except OSError:
                pass


def handle(client):
    up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        up.connect(SOCK)
        up.sendall(f"FG1 {TOKEN}\n".encode())
        t = threading.Thread(target=pipe, args=(client, up), daemon=True)
        t.start()
        pipe(up, client)
        t.join()
    except OSError:
        pass
    finally:
        client.close()
        up.close()


def main():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(128)
    with open("/workspace/.fg-bridge-ready", "w") as f:
        f.write("ready")
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
