#!/usr/bin/env python3
"""Tiny UDP echo server: python3 udp_echo.py [bind_ip] [port] [timeout_s]"""
import socket, sys, time
bind = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 3333
deadline = time.time() + (float(sys.argv[3]) if len(sys.argv) > 3 else 120)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((bind, port))
print(f"listening on {bind}:{port}", flush=True)
while time.time() < deadline:
    s.settimeout(max(0.1, deadline - time.time()))
    try:
        data, addr = s.recvfrom(2048)
    except socket.timeout:
        break
    print(f"RECV {addr[0]}:{addr[1]} {data!r}", flush=True)
    s.sendto(b"echo: " + data, addr)
