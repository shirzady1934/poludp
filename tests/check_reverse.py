"""Exercise a server-side TCP listener over a KCP-only carrier."""

import concurrent.futures
import socket
import socketserver
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

BINARY = Path(sys.argv[1]).resolve()
PROJECT = Path(__file__).resolve().parents[1]
PAYLOAD = bytes(range(256)) * 2048


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        chunks = []
        while data := self.request.recv(65536):
            chunks.append(data)
        self.request.sendall(b"".join(chunks))


def listener(process):
    line = process.stderr.readline()
    if "listener " not in line:
        raise RuntimeError(f"listener failed to start: {line}{process.stderr.read()}")
    return line.split()[-1]


with tempfile.TemporaryDirectory() as work, socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as target:
    root = Path(work)
    credentials = root / "credentials"
    sp.run([PROJECT / "scripts/generate-credentials.sh", "localhost", credentials],
           check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    processes = []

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
        sp.run([BINARY, "-config", config, "-check"], check=True)
        process = sp.Popen([BINARY, "-config", config], stderr=sp.PIPE, text=True)
        processes.append(process)
        return process

    try:
        fingerprint = sp.check_output(
            ["openssl", "x509", "-in", credentials / "client/client.pem", "-noout",
             "-fingerprint", "-sha256"], text=True
        ).strip().split("=", 1)[1].replace(":", "")
        server = launch("server", f"""server:
  kcp_listen: "127.0.0.1:0"
  reverse_forwards:
    - name: echo
      listen: "127.0.0.1:0"
      client_cert_sha256: "{fingerprint}"
""")
        address = listener(server)
        carrier = listener(server)
        host, port = address.rsplit(":", 1)
        launch("client", f"""client:
  peer: "kcp://{carrier}"
  reverse_forwards:
    - name: echo
      target: "127.0.0.1:{target.server_address[1]}"
""")

        def transfer():
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection((host, int(port)), timeout=5) as conn:
                        conn.sendall(PAYLOAD)
                        conn.shutdown(socket.SHUT_WR)
                        with conn.makefile("rb") as stream:
                            if stream.read() == PAYLOAD:
                                return
                except OSError:
                    pass
                if time.monotonic() >= deadline:
                    raise RuntimeError("reverse forward did not transfer all bytes")
                time.sleep(0.1)

        with concurrent.futures.ThreadPoolExecutor() as pool:
            list(pool.map(lambda _: transfer(), range(3)))
        print("PASS: three concurrent server-side TCP connections reached the pinned client over KCP")
    finally:
        for process in reversed(processes):
            process.terminate()
            process.wait(timeout=5)
        target.shutdown()
