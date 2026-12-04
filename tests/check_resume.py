"""Check YAML startup and byte-for-byte recovery across a carrier cut."""

import contextlib
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

BINARY = Path(sys.argv[1]).resolve()
PROJECT = Path(__file__).resolve().parents[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"ready!")
        chunks = []
        while data := self.request.recv(65536):
            chunks.append(data)
        self.request.sendall(b''.join(chunks))

class CuttableCarrier:
    def __init__(self, address):
        self.address = address
        self.listener = socket.create_server(('127.0.0.1', 0))
        self.on_connect = threading.Event()
        self.lock = threading.Lock()
        self.active = None
        self.connections = 0
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                local, _ = self.listener.accept()
            except OSError:
                return
            if self.listener.fileno() < 0:
                local.close()
                return
            remote = socket.create_connection(self.address)
            blackhole = threading.Event()
            with self.lock:
                self.blackhole = blackhole
                self.active = (local, remote)
                self.connections += 1
                self.on_connect.set()
            for a, b in ((local, remote), (remote, local)):
                threading.Thread(target=self.copy, args=(a, b, blackhole), daemon=True).start()

    @staticmethod
    def copy(src, dst, blackhole):
        try:
            while data := src.recv(65536):
                if not blackhole.is_set():
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def close(self):
        self.listener.close()
        if self.active is not None:
            self.cut()

    def stall(self):
        with self.lock:
            self.on_connect.clear()
            self.blackhole.set()

    def cut(self):
        with self.lock:
            self.on_connect.clear()
            active, self.active = self.active, None
            for conn in active:
                with contextlib.suppress(OSError):
                    conn.shutdown(socket.SHUT_RDWR)
                conn.close()



with tempfile.TemporaryDirectory() as work, socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as target:
    root = Path(work)
    credentials = root / "credentials"
    subprocess.run([PROJECT / "scripts/generate-credentials.sh", "localhost", credentials],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    destination = f"127.0.0.1:{target.server_address[1]}"
    processes = []
    lane = None

    def launch(role, sections):
        config = credentials / role / "poludp.yaml"
        config.write_text(f"""mode: {role}
tls:
  ca_file: ca.pem
  cert_file: {role}.pem
  key_file: {role}.key
  server_name: localhost
kcp:
  key_file: kcp.key
  padding: true
  repair_packets: 1
{sections}""")
        subprocess.run([BINARY, "-config", config, "-check"], cwd=root, check=True)
        process = subprocess.Popen([BINARY, "-config", config], cwd=root,
                                   stderr=subprocess.PIPE, text=True)
        processes.append(process)
        return process

    def listener(process):
        line = process.stderr.readline()
        if "listener at " not in line:
            raise RuntimeError(f"listener failed to start: {line}{process.stderr.read()}")
        return line.split()[-1]

    try:
        server = launch("server", f"""server:
  tls_listen: "127.0.0.1:0"
  kcp_listen: "127.0.0.1:0"
  allow_private:
    - "{destination}"
""")
        host, port = listener(server).rsplit(":", 1)
        udp = listener(server)
        lane = CuttableCarrier((host, int(port)))
        endpoint = f"127.0.0.1:{lane.listener.getsockname()[1]}"
        client = launch("client", f"""client:
  socks_listen: "127.0.0.1:0"
  peers:
    - "tls://{endpoint}"
    - "kcp://{udp}"
  forwards:
    - listen: "127.0.0.2:0"
      target: "{destination}"
""")
        listeners = dict(listener(client).split(":", 1) for _ in range(2))
        payload = os.urandom(3 * 1024 * 1024)
        for address in ("127.0.0.1", "127.0.0.2"):
            with socket.create_connection((address, int(listeners[address])), timeout=15) as conn, conn.makefile("rb") as stream:
                if address == "127.0.0.1":
                    conn.sendall(bytes.fromhex("05 01 00"))
                    assert stream.read(2) == bytes.fromhex("05 00")
                    conn.sendall(bytes.fromhex("05 01 00 01 7f 00 00 01") +
                                 target.server_address[1].to_bytes(2, "big"))
                    assert stream.read(10) == bytes.fromhex("05 00 00 01") + bytes(6)
                assert stream.read(6) == b"ready!"
                conn.sendall(payload[:123456])
                if address == "127.0.0.1":
                    assert lane.on_connect.wait(5)
                    lane.listener.close()
                    lane.cut()
                conn.sendall(payload[123456:])
                conn.shutdown(socket.SHUT_WR)
                assert stream.read() == payload
        print("PASS: YAML SOCKS session resumed over padded KCP with FEC; fixed TCP forwarding also passed")
    finally:
        if lane is not None:
            lane.close()
        for process in reversed(processes):
            process.terminate()
            process.wait(timeout=5)
        target.shutdown()
