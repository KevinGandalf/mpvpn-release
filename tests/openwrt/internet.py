"""The "internet" of tests/openwrt-e2e.sh: a web server that answers with the
client's address, a DNS server that notes who asked, and a bulk download."""
import socket
import struct
import threading

WEB = ("11.11.11.11", 80)  # dnsmasq drops answers with documentation addresses (rebind protection)
DNS = ("1.1.1.1", 53)
PROBE = ("1.1.1.1", 443)


def web():
    s = socket.create_server(WEB, backlog=64)
    while True:
        c, a = s.accept()
        threading.Thread(target=answer, args=(c, a), daemon=True).start()


def answer(c, a):
    try:
        req = c.recv(2048).decode(errors="replace")
        if req.startswith("GET /feed/") and ".." not in req:  # package feed
            with open("/w" + req.split()[1], "rb") as f:
                data = f.read()
            # OpenWrt's downloader insists on the length
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(data) + data)
            c.shutdown(socket.SHUT_WR)
            while c.recv(2048):  # until the router closes; a reset would cut the file
                pass
            return
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        if req.startswith("GET /bulk"):
            block = bytes(65536)
            for _ in range(16 * 40):  # 40 MiB
                c.sendall(block)
        else:
            c.sendall(b"from %s\n" % a[0].encode())
    except OSError:
        pass
    finally:
        c.close()


def probe():
    s = socket.create_server(PROBE, backlog=64)
    while True:
        s.accept()[0].close()


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(DNS)
    while True:
        q, a = s.recvfrom(4096)
        end = q.index(b"\0", 12) + 5
        qtype = struct.unpack(">H", q[end - 4:end - 2])[0]
        print("DNS", a[0], q[12:end - 5], qtype, flush=True)
        ans = b""
        if qtype == 1:
            ans = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton(WEB[0])
        s.sendto(q[:2] + b"\x81\x80\0\x01" + struct.pack(">H", bool(ans)) + b"\0\0\0\0" + q[12:end] + ans, a)


for f in (web, probe, dns):
    threading.Thread(target=f, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
