#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

repository=https://github.com/shirzady1934/poludp
version=v0.2.1
default_prefix="$HOME/.local/share/poludp"
prefix=$default_prefix
assets=
action=
role=
reverse=false

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'HELP'
Usage: install.sh [server|client] [options]

Without a role, opens an interactive server/client menu.
  --prefix DIR       Installation directory (default: ~/.local/share/poludp)
  --assets-dir DIR   Use previously downloaded release files
  --version TAG      Download a specific release
  --reverse          Server wizard also configures a reverse forward
  --install-only     Finish after setup without starting a service
  -h, --help         Show this help
HELP
}

while (($#)); do
    case $1 in
        server|client) [[ -z $role ]] || die 'Choose only one role'; role=$1 ;;
        --prefix|--assets-dir|--version)
            (($# >= 2)) || die "$1 needs a value"
            case $1 in
                --prefix) prefix=$2 ;;
                --assets-dir) assets=$2 ;;
                --version) version=$2 ;;
            esac
            shift ;;
        --install-only) action=install ;;
        --reverse) reverse=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "Unknown option: $1" ;;
    esac
    shift
done

[[ $(uname -s) == Linux ]] || die 'Prebuilt installers currently support Linux'
case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die 'Supported architectures: x86-64 and ARM64' ;;
esac
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'Use a release tag such as v0.2.1'
for tool in tar sha256sum realpath install awk sed; do
    command -v "$tool" >/dev/null || die "Install $tool and run this again"
done
if [[ -z $assets ]]; then
    command -v curl >/dev/null || die 'Install curl and run this again'
fi
prefix=$(realpath -m -- "$prefix")
[[ ! -e $prefix && ! -L $prefix ]] || die "Installation path already exists: $prefix. Use a new --prefix or the existing installation."

ask() {
    printf '%s' "$1" >&2
    IFS= read -r answer || die 'Input ended before setup was finished'
}

printf '\npoludp setup (%s, Linux %s)\n\n' "$version" "$arch"
if [[ -z $role ]]; then
    printf '1) Set up the server\n2) Set up the client\n'
    ask 'Choose 1 or 2: '
    case $answer in
        1) role=server ;;
        2) role=client ;;
        *) die 'Choose 1 or 2' ;;
    esac
fi

if [[ $role != server && $reverse == true ]]; then
    die '--reverse is a server setup option; the client reads it from the bundle'
fi

valid_port() {
    [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (($1 >= 1024 && $1 <= 65535))
}

if [[ $role == server ]]; then
    command -v openssl >/dev/null || die 'Install OpenSSL 3 before setting up the server'
    ask 'Server public IP address or domain (no port): '
    host=$answer
    if [[ $host == *:* ]]; then
        [[ $host =~ ^[0-9A-Fa-f:.]+$ ]] || die 'Enter a bare IPv6 address without brackets'
        endpoint="[$host]"
        listen_host='[::]'
    else
        [[ $host =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $host != *..* ]] ||
            die 'Enter a public IPv4 address or domain name'
        endpoint=$host
        listen_host=0.0.0.0
    fi
    ask 'Server UDP port [8444]: '
    port=${answer:-8444}
    valid_port "$port" || die 'Provide a UDP port from 1024 through 65535'
    if [[ $reverse == true ]]; then
        ask 'Server-side loopback TCP port [18080]: '
        reverse_port=${answer:-18080}
        valid_port "$reverse_port" || die 'Provide a server TCP port from 1024 through 65535'
        ask 'Port of the service on client loopback [8080]: '
        target_port=${answer:-8080}
        [[ $target_port =~ ^[1-9][0-9]{0,4}$ ]] && ((target_port <= 65535)) ||
            die 'Provide a destination TCP port from 1 through 65535'
    fi
else
    ask 'Path to the client-bundle directory from the server: '
    bundle=$answer
    [[ -d $bundle ]] || die 'Copy the client-bundle directory from the server to this machine first'
    bundle=$(realpath -- "$bundle")
    for item in poludp.yaml ca.pem client.pem client.key kcp.key; do
        [[ -f $bundle/$item ]] || die "Missing $item in the client bundle"
    done
fi

umask 077
parent=$(dirname -- "$prefix")
mkdir -p -- "$parent"
work=$(mktemp -d "$parent/.poludp-install.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
artifact="poludp-${version}-linux-${arch}.tar.gz"
if [[ -n $assets ]]; then
    cp -- "$assets/$artifact" "$assets/SHA256SUMS" "$work/"
else
    base="$repository/releases/download/$version"
    printf 'Downloading and verifying the release…\n'
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 2 -o "$work/$artifact" "$base/$artifact"
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 2 -o "$work/SHA256SUMS" "$base/SHA256SUMS"
fi
(
    cd -- "$work"
    awk -v file="$artifact" '$2 == file { print }' SHA256SUMS > asset.sha256
    [[ -s asset.sha256 ]] && sha256sum --strict -c asset.sha256
) || die 'Release checksum verification failed'
mkdir -- "$work/release" "$work/install"
tar --extract --gzip --file "$work/$artifact" --directory "$work/release" --no-same-owner
install -m 0700 "$work/release/poludp" "$work/install/poludp"

if [[ $role == server ]]; then
    if ! "$work/release/generate-credentials.sh" "$host" "$work/credentials" >"$work/keygen.log" 2>&1; then
        cat -- "$work/keygen.log" >&2
        die 'Credential generation failed'
    fi
    for item in ca.pem server.pem server.key kcp.key; do
        install -m 0600 "$work/credentials/server/$item" "$work/install/$item"
    done
    mv -- "$work/credentials/client" "$work/install/client-bundle"
    mv -- "$work/credentials/authority" "$work/install/authority"
    sed "s|0[.]0[.]0[.]0:8444|$listen_host:$port|" "$work/release/server.yaml" >"$work/install/poludp.yaml"
    sed -e "s|kcp://relay[.]example[.]net:8444|kcp://$endpoint:$port|" \
        -e "s|relay[.]example[.]net|$host|" \
        "$work/release/client.yaml" >"$work/install/client-bundle/poludp.yaml"
    if [[ $reverse == true ]]; then
        cat >>"$work/install/poludp.yaml" <<REVERSE
  reverse_forwards:
    - name: service
      listen: "127.0.0.1:$reverse_port"
REVERSE
        cat >>"$work/install/client-bundle/poludp.yaml" <<REVERSE
  reverse_forwards:
    - name: service
      target: "127.0.0.1:$target_port"
REVERSE
    fi
    "$work/install/poludp" -config "$work/install/client-bundle/poludp.yaml" -check
else
    for item in poludp.yaml ca.pem client.pem client.key kcp.key; do
        install -m 0600 "$bundle/$item" "$work/install/$item"
    done
fi
"$work/install/poludp" -config "$work/install/poludp.yaml" -check
mv -T --no-clobber -- "$work/install" "$prefix"
[[ ! -d $work/install ]] || die "Installation path appeared during setup: $prefix"

printf '\nInstalled poludp in %s\n' "$prefix"
if [[ $role == server ]]; then
    printf 'Allow inbound UDP %s on the server and cloud firewall.\n' "$port"
    if [[ $reverse == true ]]; then
        printf 'Reverse TCP forward: server 127.0.0.1:%s to client 127.0.0.1:%s.\n' "$reverse_port" "$target_port"
    fi
    printf 'Securely copy this directory to the client: %s/client-bundle\n' "$prefix"
    printf 'Back up %s/authority offline. It contains the CA private key.\n' "$prefix"
else
    printf 'The example SOCKS5 proxy is 127.0.0.1:1080 when poludp is running.\n'
fi
printf 'Run manually: %q -config %q\n' "$prefix/poludp" "$prefix/poludp.yaml"

if [[ -z $action ]]; then
    printf '\n1) Start now in this terminal\n2) Start as a systemd user service\n3) Finish without starting\n'
    ask 'Choose 1, 2 or 3 [3]: '
    case ${answer:-3} in
        1) action=run ;;
        2) action=systemd ;;
        3) action=install ;;
        *) die 'Installation is complete. Use the manual command above to start.' ;;
    esac
fi

case $action in
    run)
        rm -rf -- "$work"
        trap - EXIT
        exec "$prefix/poludp" -config "$prefix/poludp.yaml"
        ;;
    systemd)
        [[ $prefix == "$(realpath -m -- "$default_prefix")" ]] ||
            die 'Automatic service setup requires the default installation directory'
        command -v systemctl >/dev/null || die 'systemd is unavailable. Use the manual command above.'
        systemctl --user show-environment >/dev/null ||
            die 'The systemd user manager is unavailable. Use the manual command above.'
        service_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
        mkdir -p -- "$service_dir"
        service="$service_dir/poludp.service"
        (
            set -o noclobber
            cat >"$service" <<'UNIT'
[Unit]
Description=poludp tunnel

[Service]
Type=simple
ExecStart="%h/.local/share/poludp/poludp" -config "%h/.local/share/poludp/poludp.yaml"
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
UNIT
        ) || die "Could not create $service. An existing service was preserved."
        systemctl --user daemon-reload
        systemctl --user enable --now poludp.service
        printf 'Check the service with: systemctl --user status poludp.service\n'
        printf 'For startup before login, enable lingering for this user if your system permits it.\n'
        ;;
esac
