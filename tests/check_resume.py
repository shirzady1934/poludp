"""Check YAML startup and byte-for-byte recovery across a carrier cut."""

import select
import time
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

class UDPLab:
    def __init__(self, target):
        self.target = target
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.listener.bind(("127.0.0.1", 0))
        self.clients = {}
        self.upstreams = {}
        self.drops = 0
        self.loss_until = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.forward, daemon=True)
        self.thread.start()

    @property
    def address(self):
        return self.listener.getsockname()

    def blackhole(self, seconds):
        self.loss_until = time.monotonic() + seconds

    def close(self):
        self.stop.set()
        self.thread.join(2)
        for sock in [self.listener, *self.upstreams]:
            sock.close()

    def forward(self):
        while not self.stop.is_set():
            readable, _, _ = select.select([self.listener, *self.upstreams], [], [], 0.02)
            for sock in readable:
                if sock == self.listener:
                    data, peer = sock.recvfrom(65536)
                    if peer not in self.clients:
                        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        upstream.connect(self.target)
                        self.clients[peer] = upstream
                        self.upstreams[upstream] = peer
                    dest, addr = self.clients[peer], None
                else:
                    try:
                        data = sock.recv(65536)
                    except ConnectionRefusedError:
                        continue
                    dest, addr = self.listener, self.upstreams[sock]
                if time.monotonic() < self.loss_until:
                    self.drops += 1
                elif addr is None:
                    dest.send(data)
                else:
                    dest.sendto(data, addr)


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
  kcp_listen: "127.0.0.1:0"
  allow_private:
    - "{destination}"
""")
        host, port = listener(server).rsplit(":", 1)
        lane = UDPLab((host, int(port)))
        endpoint = f"127.0.0.1:{lane.address[1]}"
        client = launch("client", f"""client:
  socks_listen: "127.0.0.1:0"
  peer: "kcp://{endpoint}"
  forwards:
    - listen: "127.0.0.2:0"
      target: "{destination}"
""")
        listeners = dict(listener(client).split(":", 1) for _ in range(2))
        payload = os.urandom(3 * 1024 * 1024)
        for address in ("127.0.0.1", "127.0.0.2"):
            with socket.create_connection((address, int(listeners[address])), timeout=30) as conn, conn.makefile("rb") as stream:
                if address == "127.0.0.1":
                    conn.sendall(bytes.fromhex("05 01 00"))
                    assert stream.read(2) == bytes.fromhex("05 00")
                    conn.sendall(bytes.fromhex("05 01 00 01 7f 00 00 01") +
                                 target.server_address[1].to_bytes(2, "big"))
                    assert stream.read(10) == bytes.fromhex("05 00 00 01") + bytes(6)
                assert stream.read(6) == b"ready!"
                conn.sendall(payload[:123456])
                if address == "127.0.0.1":
                    lane.blackhole(14)
                conn.sendall(payload[123456:])
                conn.shutdown(socket.SHUT_WR)
                assert stream.read() == payload
        assert lane.drops > 0 and len(lane.clients) >= 2
        print("PASS: same SOCKS socket resumed after 14s of UDP loss; fixed TCP forwarding also passed")
    finally:
        if lane is not None:
            lane.close()
        for process in reversed(processes):
            process.terminate()
            process.wait(timeout=5)
        target.shutdown()
