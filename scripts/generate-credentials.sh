#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: $0 SERVER_IP_OR_DOMAIN [NEW_OUTPUT_DIRECTORY]" >&2
    exit 2
fi
name=$1
case "$name" in
    ''|*[!A-Za-z0-9.:-]*|.*|*..*|*.)
        echo "Provide a bare IP address or domain name" >&2
        exit 2 ;;
    *:*) san_type=IP ;;
    *[!0-9.]*) san_type=DNS ;;
    *) san_type=IP ;;
esac
out=${2:-credentials}
command -v openssl >/dev/null
umask 077
mkdir -- "$out"
mkdir -- "$out/authority" "$out/server" "$out/client"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -noenc -sha256 -days 3650 -subj '/CN=poludp private CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$out/authority/ca.key" -out "$out/authority/ca.pem"

for role in server client; do
    peer="$out/$role"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -noenc -subj "/CN=poludp $role" -keyout "$peer/$role.key" \
        -out "$out/authority/$role.csr"
    {
        printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature'
        if [ "$role" = server ]; then
            printf '%s\n' 'extendedKeyUsage=serverAuth' "subjectAltName=$san_type:$name"
        else
            printf '%s\n' 'extendedKeyUsage=clientAuth'
        fi
    } > "$out/authority/$role.ext"
    openssl x509 -req -sha256 -days 365 -in "$out/authority/$role.csr" \
        -CA "$out/authority/ca.pem" -CAkey "$out/authority/ca.key" \
        -CAcreateserial -extfile "$out/authority/$role.ext" -out "$peer/$role.pem"
    cp -- "$out/authority/ca.pem" "$peer/ca.pem"
done

openssl rand -out "$out/server/kcp.key" 32
cp -- "$out/server/kcp.key" "$out/client/kcp.key"
printf 'Credentials written to %s. Keep authority/ offline and copy only the directory of each peer.\n' "$out"
