#!/usr/bin/env python3
import re
import socket


HOST, PORT = "REDACTED", 0  # challenge host:port


def recv_until(sock, marker):
    data = b""
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("server closed the connection")
        data += chunk
    return data


with socket.create_connection((HOST, PORT)) as sock:
    recv_until(sock, b"> ")
    sock.sendall(b"5\n")

    challenge = recv_until(sock, b"Your Classification Bits: ")
    words = re.search(rb"Challenge Words: (.+)\n", challenge).group(1).split()

    # Every zero training sample is a^k, and every one sample is a^k*b.
    bits = b"".join(b"1" if b"b" in word else b"0" for word in words)
    sock.sendall(bits + b"\n")

    answer = b""
    while chunk := sock.recv(4096):
        answer += chunk
    print(answer.decode(), end="")
