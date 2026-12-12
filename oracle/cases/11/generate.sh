#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$1"
openssl req -x509 -newkey rsa:2048 -nodes -days 14 -sha256 -set_serial 100 \
    -subj '/CN=S11 disposable root CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout root.key -out root.pem
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=S11 disposable issuing CA' \
    -keyout issuing.key -out issuing.req
printf '%s\n' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' \
    'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' > issuing.ext
openssl x509 -req -in issuing.req -CA root.pem -CAkey root.key -set_serial 101 -days 12 \
    -sha256 -extfile issuing.ext -out issuing.pem
leaf() {
    local name="$1" host="$2" serial="$3"
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" -keyout "$name.key" -out "$name.req"
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
        'extendedKeyUsage=serverAuth' "subjectAltName=DNS:$host" > "$name.ext"
    openssl x509 -req -in "$name.req" -CA issuing.pem -CAkey issuing.key -set_serial "$serial" \
        -days 7 -sha256 -extfile "$name.ext" -out "$name.pem"
}
leaf fallback default.invalid 102
leaf exact-a secure.fixture.test 103
leaf exact-b secure.fixture.test 104
leaf wildcard '*.branch.fixture.test' 105
openssl pkey -in exact-a.key -traditional -out exact-a-pkcs1.key
mkdir -p expired-ca-work
: > expired-ca-work/index.txt
printf '%s\n' 6A > expired-ca-work/serial
cat > expired-ca-work/ca.cnf <<'CONF'
[ca]
default_ca = local_fixture
[local_fixture]
certificate = issuing.pem
private_key = issuing.key
database = expired-ca-work/index.txt
serial = expired-ca-work/serial
new_certs_dir = expired-ca-work
default_md = sha256
policy = fixture_subject
[fixture_subject]
commonName = supplied
CONF
openssl ca -config expired-ca-work/ca.cnf -batch -notext -in exact-a.req -out expired.pem \
    -extfile exact-a.ext -startdate 20200101000000Z -enddate 20200102000000Z
