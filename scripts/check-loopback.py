#!/usr/bin/env python3
"""Verify local TCP handshakes and UDP datagrams without saving packets."""
import argparse
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading
import time

INSTALLED = Path("/usr/local/libexec/multitool-mt-capture")
LOCAL = Path(__file__).resolve().parents[1] / "target/release/mt-capture"


def exchange(family, host):
    """Use only ephemeral ports owned by this process."""
    flows = set()
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(family, kind) as server, socket.socket(family, kind) as client:
            for sock in (server, client):
                sock.settimeout(2)
                sock.bind((host, 0))
            dst = server.getsockname()
            src = client.getsockname()
            if kind == socket.SOCK_STREAM:
                server.listen(1)
                client.connect(dst)
                conn, remote = server.accept()
                with conn:
                    conn.settimeout(2)
                    client.sendall(b"multitool")
                    received = conn.recv(9, socket.MSG_WAITALL)
                flows.add(("SYN", host, src[1], dst[1]))
                flows.add(("SYN-ACK", host, dst[1], src[1]))
            else:
                client.sendto(b"multitool", dst)
                received, remote = server.recvfrom(64)
                flows.add(("UDP", host, src[1], dst[1]))
            if remote != src or received != b"multitool":
                raise RuntimeError("Не совпали данные локального теста")
    print(f"{host} — TCP и UDP доставлены")
    return flows


def match(packet):
    src, sport = packet["src"].rsplit(":", 1)
    dst, dport = packet["dst"].rsplit(":", 1)
    if src != dst:
        return None
    flags = packet["flags"]
    proto = {2: "SYN", 18: "SYN-ACK"}.get(flags & 0x17) if flags is not None else "UDP"
    return (proto, src.strip("[]"), int(sport), int(dport))


def run(traffic_only):
    if os.geteuid() == 0:
        raise RuntimeError("Запускайте проверку обычным пользователем")
    if traffic_only:
        exchange(socket.AF_INET, "127.0.0.1")
        exchange(socket.AF_INET6, "::1")
        print("Проверена только доставка, без захвата.")
        return
    helper = INSTALLED if INSTALLED.is_file() else LOCAL
    print(f"UID {os.geteuid()}, помощник {helper}")
    proc = subprocess.Popen([helper, "--interface", "lo"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
    events = queue.Queue(maxsize=256)

    def reader():
        for line in proc.stdout:
            events.put(line)
        events.put(None)

    def event(deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise queue.Empty
        line = events.get(timeout=remaining)
        if line is None:
            raise RuntimeError("Помощник завершился до конца проверки")
        obj = json.loads(line)
        if "Error" in obj:
            raise RuntimeError(obj["Error"])
        return obj

    try:
        threading.Thread(target=reader, daemon=True).start()
        if "Ready" not in event(time.monotonic() + 5):
            raise RuntimeError("Помощник не подтвердил открытие lo")
        expected = exchange(socket.AF_INET, "127.0.0.1") | exchange(socket.AF_INET6, "::1")
        deadline = time.monotonic() + 5
        while expected:
            try:
                evt = event(deadline)
            except queue.Empty:
                raise RuntimeError(f"Не все тестовые пакеты получены: {sorted(expected)}") from None
            if "Packet" in evt:
                expected.discard(match(evt["Packet"]))
        print("OK — lo: IPv4 и IPv6, оба TCP SYN, оба SYN-ACK и обе UDP-датаграммы захвачены.")
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--traffic-only", action="store_true")
    try:
        run(parser.parse_args().traffic_only)
    except queue.Empty:
        sys.exit("Таймаут открытия lo")
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(str(error))
