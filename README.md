# poludp

poludp connects two machines over one authenticated **KCP-over-UDP** tunnel.
It supports three ways to use that same connection:

| Mode | Where you connect | Where it goes |
| --- | --- | --- |
| SOCKS5 | Client's local proxy | Destination chosen by the application, via the server |
| Forward TCP port | A port on the client | Fixed destination reachable from the server |
| Reverse TCP port | A port on the server | Fixed destination reachable from the client |

Mutual TLS authenticates both peers. Packet padding and forward error
correction (FEC) are included. An application connection can resume after
a brief interruption if both application sockets stay open and the server
process is still running. If the network blocks all UDP to the server, the
tunnel stops until that ends; there is no other transport to fall back to.

## Install without Go

The installer supports Linux x86-64 and ARM64. It downloads the prebuilt
binary for your machine, verifies its checksum, and creates the YAML for you.
It installs under `~/.local/share/poludp` and runs without sudo.
Install `curl`, `tar`, and the usual GNU core utilities on both hosts.
The server wizard also needs OpenSSL 3.

### 1. Set up the server

Run these commands on the server:

```sh
curl -fsSLo install-poludp.sh https://github.com/shirzady1934/poludp/releases/download/v0.2.1/install.sh
bash install-poludp.sh server
```

Enter the server’s **public IP address or domain** and accept UDP port
`8444` or choose another. An IP address works without a domain. Choose
**Start now** or **systemd user service** at the end. Keep the terminal
open if you start it in the foreground.

Allow inbound traffic on the chosen **UDP** port in the server and cloud
firewalls. Restrict the source to the client’s public IP when possible.

### 2. Copy the client bundle and run the client wizard

Transfer only the `client-bundle` directory to the client by a secure method
you already use. On the client, run:

```sh
curl -fsSLo install-poludp.sh https://github.com/shirzady1934/poludp/releases/download/v0.2.1/install.sh
bash install-poludp.sh client
```

Enter the local path to the copied directory when asked. Treat that bundle as
a secret. The server wizard also creates an `authority` directory with a CA
private key. Store it
offline and keep it separate from the client bundle.

### 3. Use your proxy

With both peers running, configure your application for SOCKS5 at
`127.0.0.1:1080`, with remote DNS enabled, or try:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

To start manually or check the user service:

```sh
~/.local/share/poludp/poludp -config ~/.local/share/poludp/poludp.yaml
systemctl --user status poludp.service
journalctl --user -u poludp.service -n 50
```

For startup before login, a system administrator may need to enable lingering
for the service account. Run `bash install-poludp.sh --help` for install-only
mode, custom directories, and installation with release files downloaded
elsewhere. The installer preserves an existing installation or service.

### Optional: open a server-side port to a client service

For a fresh server setup, run the wizard with `--reverse`:

```sh
bash install-poludp.sh server --reverse
```

By default, this creates a server listener at `127.0.0.1:18080` and forwards
it through the UDP tunnel to `127.0.0.1:8080` on the client. The client
bundle includes the matching configuration. Run your service on the client
first. Then, on the **server**, connect to `127.0.0.1:18080`. For an HTTP
service, for example:

```sh
curl http://127.0.0.1:18080/
```

To add a reverse forward to an existing installation, see
[Reverse TCP forwarding](#reverse-tcp-forwarding) below.

### Install without access to GitHub

On a machine with GitHub access, get `install.sh`, `SHA256SUMS`, and the
Linux archive for the target machine’s architecture from the
[v0.2.1 release](https://github.com/shirzady1934/poludp/releases/tag/v0.2.1).
Transfer those three files to the same directory on the target. Then run:

```sh
bash ./install.sh server --assets-dir .
# On the client, use the same release files and copy the client bundle first:
bash ./install.sh client --assets-dir .
```

The installer verifies the local archive against `SHA256SUMS`.

## Fixed TCP forwards

Add entries under `client.forwards` to bind a local TCP port to a single
destination. You may use fixed forwards with or without a SOCKS listener.

```yaml
client:
  socks_listen: "127.0.0.1:1080"
  peer: "kcp://relay.example.net:8444"
  forwards:
    - listen: "127.0.0.1:1443"
      target: "example.com:443"
```

Destinations must use globally routable addresses by default. To permit a
specific private destination, add its exact host and port under
`server.allow_private`, for example `"127.0.0.1:8080"`. Only permit targets
you intend to expose to authenticated clients.

## Reverse TCP forwarding

Add matching entries to the existing `server` and `client` YAML sections:

```yaml
# On the server
server:
  kcp_listen: "0.0.0.0:8444"
  reverse_forwards:
    - name: local-app
      listen: "127.0.0.1:18080"
```

```yaml
# On the client
client:
  peer: "kcp://relay.example.net:8444"
  reverse_forwards:
    - name: local-app
      target: "127.0.0.1:8080"
```

The client opens an authenticated carrier to the server and waits for
connections. The server only offers connections for names it has configured.
The client chooses the destination from its own YAML. If a carrier drops
after the connection starts, the same session-resume mechanism applies.

A server listener is loopback-only by default. To expose it to another host,
bind an explicit non-loopback IP and set `allow_public: true` on that entry.
Incoming callers have the access level of the forwarded service. Restrict
the listening port with a firewall and use application authentication
where appropriate.

If several distinct clients share a CA, set `client_cert_sha256` on the
server entry to pin that forward to one client certificate. Use its SHA-256
fingerprint, with or without colons:

```sh
openssl x509 -in client.pem -noout -fingerprint -sha256
```

The client keeps one to four idle registrations per reverse name, fewer when
`connection_limit` is small, so that several callers can connect at once. Each takes
a slot on the server. Leave spare capacity in `connection_limit` for these
registrations as well as active streams. A caller that finds no waiting client
within fifteen seconds is disconnected. A client with reverse forwards and
no local SOCKS or forward settings runs in reverse-only mode.

## Configuration reference

| YAML setting | Meaning |
| --- | --- |
| `mode` | `server` or `client` |
| `connection_limit` | Maximum simultaneous connections, including interrupted sessions and idle reverse registrations. Default 128. Browsers open many connections, so low values make pages fail |
| `tls.ca_file`, `tls.cert_file`, `tls.key_file` | Private CA certificate, peer certificate, and peer private key |
| `tls.server_name` | Expected server certificate SAN on the client |
| `kcp.key_file` | Shared raw 32-byte KCP key |
| `kcp.padding` | Authenticated variable-length UDP padding. Always enabled; the field is only accepted for old configurations |
| `kcp.repair_packets` | 0–3 repair packets per ten data packets. Match on both peers. Defaults to 1 |
| `server.kcp_listen` | UDP bind address for the KCP server, as `HOST:PORT` or `HOST:FIRST-LAST`. On a server with several public IPs, name the one that clients use |
| `server.allow_private` | Exact destination host and port exceptions |
| `client.peer` | Single KCP endpoint URL, for example `kcp://relay.example.net:8444` or `kcp://relay.example.net:8444-8453` |
| `client.socks_listen` | Local SOCKS5 bind address. Defaults to `127.0.0.1:1080` when no forward or reverse ports are configured |
| `client.forwards` | List of loopback `listen` addresses and fixed TCP `target` addresses |
| `server.reverse_forwards` | Named server TCP listeners. Optional `allow_public` and `client_cert_sha256` |
| `client.reverse_forwards` | Matching names and fixed TCP targets on the client side |

poludp rejects unknown YAML keys. Run `-check` after editing YAML or renewing
credentials. It checks files, settings and the dates of this peer's certificate
without opening listeners.

## Unreliable and filtered networks

Every UDP datagram is encrypted, varies in size, and carries no fixed bytes. The
server ignores datagrams without the shared key, and captured ones that are sent
again, except for datagrams of the last hour after a restart. An observer still sees
both IP addresses, the ports, the timing and the amount of traffic, so no setting
makes the tunnel undetectable.

- **Blocked flows.** The client notices a silent connection after about eight
  seconds and resumes from a new source port, on another server port if there is
  a range.
- **Blocked ports.** Give both peers the same range of up to 64 ports, and open it
  in the firewalls. The client moves to another port when one stops answering:

  ```yaml
  # On the server
  server:
    kcp_listen: "0.0.0.0:8444-8453"
  ```

  ```yaml
  # On the client
  client:
    peer: "kcp://relay.example.net:8444-8453"
  ```

- **Unreliable DNS.** Use an IP address in `client.peer`. With a domain, the client
  keeps trying the last address that worked when DNS fails or gives a new answer.
- **Clocks.** Keep both clocks within an hour of each other. The server ignores
  connections outside that window, and logs when it does.

### Upgrading from v0.2.x

The installer does not replace an existing installation. On each host, download the
new archive and `SHA256SUMS` from the release page, then run:

```sh
sha256sum --ignore-missing -c SHA256SUMS &&
tar -xzf poludp-*-linux-*.tar.gz ./poludp &&
install -m 0700 poludp ~/.local/share/poludp/poludp.new &&
mv ~/.local/share/poludp/poludp.new ~/.local/share/poludp/poludp &&
systemctl --user restart poludp.service
```

Peers can be upgraded one at a time. Port ranges need the new version on both.
Until both run it, an application that stops reading for more than about 90 seconds
can still lose its connection, and an aborted connection can hold its slot for as
long.

Datagrams captured from v0.2.1 clients can be repeated hours later and get an answer.
To end that, replace `kcp.key` with the same new file on all peers once every client
is upgraded: `openssl rand -out kcp.key 32`.

### Upgrading from v0.1.x

The current release uses padded KCP as its only carrier. Set
`server.kcp_listen` and `client.peer`, and remove any unused listener
or WebSocket sections from old configurations. A previous `client.peers`
list is still accepted if it contains exactly one KCP URL. Existing padded
KCP credentials remain usable. Match the FEC setting on both peers.

## Troubleshooting

- If the service fails before listening, run `-check` and check its logs for an inaccessible file, YAML error, or incompatible KCP settings.
- If the SOCKS port accepts connections but requests time out, verify that the server is listening on the configured UDP port. Check both the host firewall and cloud rules.
- If TLS fails, verify the client trusts the correct CA, the certificate SAN matches `tls.server_name`, the peer roles were generated correctly, and the certificates have not expired.
- If KCP never establishes a session, confirm the two copies of the shared key match and both peers use the same FEC setting.
- Session recovery buffers up to 2 MiB of unacknowledged application bytes per direction and retains disconnected sessions for roughly 90 seconds. A server restart or closed application socket ends the session. An application whose session is lost sees a connection reset, not a normal end of stream.

## Developer setup

### Build from source

Install Go 1.27 or later. OpenSSL 3 is needed only for credential generation.

```sh
git clone https://github.com/shirzady1934/poludp.git
cd poludp
go build -o poludp .
```

For a portable Linux binary on your current architecture, run
`CGO_ENABLED=0 go build -o poludp .`. To cross-compile from another operating
system, set `GOOS=linux` and set `GOARCH` to match the server, for example
`amd64` or `arm64`.

### Manual configuration

#### 1. Generate credentials

Use either a public IP address or a domain for the server certificate.
The client verifies the same value in `tls.server_name`.

On a trusted machine, run:

```sh
./scripts/generate-credentials.sh relay.example.net
cp examples/server.yaml credentials/server/poludp.yaml
cp examples/client.yaml credentials/client/poludp.yaml
```

Use your own IP address or domain in the credential command, in
`client.peer`, and in `tls.server_name`. Put brackets around an IPv6 address
in the peer URL, and omit them in `tls.server_name`. The script creates an offline CA,
a separate certificate and key for each role, and a shared 32-byte KCP key.
The peer certificates expire after one year. The directory must be new.

Copy the binary and only the contents of `credentials/server/` to the server.
Copy the binary and only the contents of `credentials/client/` to the client.
The system-wide service steps below expect the `credentials/server` or
`credentials/client` directory itself.
Use a trusted transfer method. Keep `credentials/authority/` offline and
keep the private keys and KCP key readable only by the account running poludp.
The examples resolve relative credential paths from the YAML file's directory.

#### 2. Open the carrier port

Allow **UDP 8444** on the server's firewall and any cloud security group.
Restrict the source to the client's public IP when possible. The example
server binds to `0.0.0.0:8444`. To use another UDP port, change both the server
listener and the peer URL, and update the firewall rule.

The client binds its proxy to loopback. Local users who can connect to that port
can use the proxy. The SOCKS listener supports TCP CONNECT.

#### 3. Check and start both sides

Run these commands in the directory containing the binary and YAML file on
each host, starting with the server:

```sh
./poludp -config poludp.yaml -check
./poludp -config poludp.yaml
```

On the client, try:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

Use SOCKS5 with remote DNS in applications that support it. With curl,
`socks5h://` tells the server to resolve the requested hostname.

### Install a system-wide service

On each host, install the binary at `/usr/local/bin/poludp` and place that
host's YAML and credentials in `/etc/poludp/`. Use a dedicated service account
named `poludp` with read access to those files.

For example, on a fresh Linux host, run the following from the build directory.
Set `ROLE` to `server` or `client` for that host, using its credential bundle.

```sh
ROLE=server
sudo useradd --system --no-create-home --shell /usr/sbin/nologin poludp
sudo install -m 0755 ./poludp /usr/local/bin/poludp
sudo install -d -o poludp -g poludp -m 0750 /etc/poludp
sudo install -o poludp -g poludp -m 0600 credentials/"$ROLE"/poludp.yaml /etc/poludp/
sudo install -o poludp -g poludp -m 0600 credentials/"$ROLE"/ca.pem /etc/poludp/
sudo install -o poludp -g poludp -m 0600 credentials/"$ROLE"/"$ROLE".pem /etc/poludp/
sudo install -o poludp -g poludp -m 0600 credentials/"$ROLE"/"$ROLE".key /etc/poludp/
sudo install -o poludp -g poludp -m 0600 credentials/"$ROLE"/kcp.key /etc/poludp/
sudo -u poludp /usr/local/bin/poludp -config /etc/poludp/poludp.yaml -check
```

Create `/etc/systemd/system/poludp.service` on each host:

```ini
[Unit]
Description=poludp tunnel
After=network-online.target
Wants=network-online.target

[Service]
User=poludp
ExecStart=/usr/local/bin/poludp -config /etc/poludp/poludp.yaml
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now poludp
sudo systemctl status poludp
sudo journalctl -u poludp -n 50
```

The example carrier uses an unprivileged port. If you need a public privileged
port, forward it to the unprivileged listener using your host or load balancer.

### Tests

```sh
go test -race ./...
go vet ./...
go build -o poludp .
python3 tests/check_resume.py ./poludp
python3 tests/check_reverse.py ./poludp
```

`go test -short ./...` skips the tests that wait for timeouts.
The integration test requires Python 3 and OpenSSL. It opens temporary
loopback sockets, temporarily drops UDP traffic and checks that the original application
socket still transfers the correct bytes. The reverse test starts a
server-side listener and exercises concurrent connections to the client.

### Build release archives

```sh
./scripts/build-release.sh v0.2.1 ./release-v0.2.1
```

The script generates Linux amd64 and arm64 archives, the setup installer,
`SHA256SUMS`, and a source archive containing the build dependencies and their
license notices. From the extracted source archive, use
`go build -buildvcs=false -mod=vendor -o poludp .` to build without fetching dependencies.

## License

GNU General Public License, version 3 only. See [LICENSE](LICENSE). Bundled dependencies retain their own license notices.
