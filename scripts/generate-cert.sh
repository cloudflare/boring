#!/usr/bin/env bash
# Regenerates the checked-in TLS certificate fixtures with reproducible output.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
workspace_root="$(cd -- "${script_dir}/.." && pwd)"
boring_test="${workspace_root}/boring/test"
boring_ssl_test="${workspace_root}/boring/src/ssl/test"
hyper_test="${workspace_root}/hyper-boring/tests/test"
tokio_test="${workspace_root}/tokio-boring/tests"

if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [EXPIRATION_DATE]" >&2
  exit 1
fi

expiration_date=${1:-2025-12-31}
if [[ ! ${expiration_date} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "Expiration date must use YYYY-MM-DD format: ${expiration_date}" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Required command not found: openssl" >&2
  exit 1
fi

required_keys=(
  "${boring_test}/key.pem"
  "${boring_test}/root-ca.key"
  "${boring_test}/root-ca-2.key"
  "${boring_test}/intermediate-ca.key"
  "${hyper_test}/key.pem"
  "${tokio_test}/key.pem"
)

for key in "${required_keys[@]}"; do
  if [[ ! -f "${key}" ]]; then
    echo "Required test private key not found: ${key}" >&2
    exit 1
  fi
done

temporary_dir="$(mktemp -d "${TMPDIR:-/tmp}/boring-test-certificates.XXXXXX")"
trap 'rm -rf "${temporary_dir}"' EXIT

cat >"${temporary_dir}/openssl.cnf" <<EOF
[ ca ]
default_ca = test_ca

[ test_ca ]
database = ${temporary_dir}/index.txt
new_certs_dir = ${temporary_dir}/new-certs
serial = ${temporary_dir}/serial
default_md = sha256
policy = test_policy
unique_subject = no

[ test_policy ]
countryName = optional
stateOrProvinceName = optional
localityName = optional
organizationName = optional
organizationalUnitName = optional
commonName = optional
emailAddress = optional

[ root_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:true
keyUsage = critical,keyCertSign,cRLSign

[ expired_root_ca ]
subjectKeyIdentifier = hash
basicConstraints = CA:true

[ intermediate_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign

[ path_len_ca_1 ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = critical,CA:true,pathlen:1
keyUsage = critical,keyCertSign,cRLSign

[ server ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = CA:false
keyUsage = critical,digitalSignature,keyEncipherment

[ localhost_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
basicConstraints = CA:true
subjectAltName = DNS:localhost
EOF

mkdir "${temporary_dir}/new-certs"

if date -u -r 0 +%s >/dev/null 2>&1; then
  expiration_epoch="$(date -j -u -f '%Y-%m-%d %H:%M:%S' \
    "${expiration_date} 00:00:00" +%s)"
  format_certificate_time() {
    date -u -r "$1" +%Y%m%d%H%M%SZ
  }
else
  expiration_epoch="$(date -u -d "${expiration_date}" +%s)"
  format_certificate_time() {
    date -u -d "@$1" +%Y%m%d%H%M%SZ
  }
fi

active_start="$(format_certificate_time "$((expiration_epoch - 30 * 86400))")"
active_end="$(format_certificate_time "$((expiration_epoch + 86400 - 1))")"
verify_time=$((expiration_epoch - 6 * 86400))
expired_start=20231204103047Z
expired_end=20231214103047Z
root_subject="/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd"
server_subject="${root_subject}/CN=foobar.com"
intermediate_subject="/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd Intermediate"
path_len_root_subject="/CN=Path Len Rollover Test Root"
path_len_int2_subject="/CN=Path Len Rollover Test Int2"
path_len_int1_subject="/CN=Path Len Rollover Test Int1"
path_len_leaf_subject="/CN=localhost"

reset_ca_database() {
  local serial=$1

  : >"${temporary_dir}/index.txt"
  printf '%s\n' "${serial}" >"${temporary_dir}/serial"
}

create_request() {
  local key=$1
  local subject=$2
  local request=$3

  openssl req -new -batch -sha256 \
    -key "${key}" \
    -subj "${subject}" \
    -out "${request}"
}

run_ca() {
  local log="${temporary_dir}/openssl-ca.log"

  if ! openssl ca "$@" >"${log}" 2>&1; then
    cat "${log}" >&2
    return 1
  fi
}

self_sign() {
  local key=$1
  local subject=$2
  local extensions=$3
  local serial=$4
  local start=$5
  local end=$6
  local output=$7
  local request="${temporary_dir}/request.pem"

  create_request "${key}" "${subject}" "${request}"
  reset_ca_database "${serial}"
  run_ca -selfsign -batch -notext \
    -config "${temporary_dir}/openssl.cnf" \
    -keyfile "${key}" \
    -in "${request}" \
    -extensions "${extensions}" \
    -startdate "${start}" \
    -enddate "${end}" \
    -out "${output}"
}

sign() {
  local issuer_certificate=$1
  local issuer_key=$2
  local key=$3
  local subject=$4
  local extensions=$5
  local serial=$6
  local start=$7
  local end=$8
  local output=$9
  local request="${temporary_dir}/request.pem"

  create_request "${key}" "${subject}" "${request}"
  reset_ca_database "${serial}"
  run_ca -batch -notext \
    -config "${temporary_dir}/openssl.cnf" \
    -cert "${issuer_certificate}" \
    -keyfile "${issuer_key}" \
    -in "${request}" \
    -extensions "${extensions}" \
    -startdate "${start}" \
    -enddate "${end}" \
    -out "${output}"
}

certificate_sha1() {
  local certificate=$1

  openssl x509 -in "${certificate}" -noout -fingerprint -sha1 |
    awk -F= '{ gsub(":", "", $2); print tolower($2) }'
}

certificate_signature() {
  local certificate=$1
  local signature

  signature="$(openssl x509 -in "${certificate}" -noout -text |
    awk '
      /^[[:space:]]*Signature Algorithm:/ {
        found_signature_algorithm = 1
        value = ""
        next
      }
      found_signature_algorithm && /Signature Value:/ { next }
      found_signature_algorithm {
        line = $0
        gsub(/[[:space:]:]/, "", line)
        if (line ~ /^[[:xdigit:]]+$/) value = value tolower(line)
      }
      END { printf "%s", value }
    ')"

  if [[ -z ${signature} || ! ${signature} =~ ^[[:xdigit:]]+$ ||
    $(( ${#signature} % 2 )) -ne 0 ]]; then
    echo "Failed to extract certificate signature: ${certificate}" >&2
    return 1
  fi

  printf '%s' "${signature}"
}

write_verify_time_fixture() {
  local output=$1

  cat >"${output}" <<EOF
// @generated by scripts/generate-cert.sh; do not edit.

pub const VERIFY_TIME: boring_sys::time_t = ${verify_time};
EOF
}

# Primary Boring test chain and leaf variants.
self_sign \
  "${boring_test}/root-ca.key" "${root_subject}" root_ca 1000 \
  "${active_start}" "${active_end}" "${boring_test}/root-ca.pem"
sign \
  "${boring_test}/root-ca.pem" "${boring_test}/root-ca.key" \
  "${boring_test}/key.pem" "${server_subject}" server 1001 \
  "${active_start}" "${active_end}" "${boring_ssl_test}/cert.pem"
sign \
  "${boring_test}/root-ca.pem" "${boring_test}/root-ca.key" \
  "${boring_test}/key.pem" \
  "/C=AU/ST=Some-State/L=Internet Widgits Pty Ltd/CN=*.foobar.com" \
  server 1002 "${active_start}" "${active_end}" \
  "${boring_test}/cert-wildcard.pem"

# Intermediate and cross-signed paths used by the trusted-first tests.
sign \
  "${boring_test}/root-ca.pem" "${boring_test}/root-ca.key" \
  "${boring_test}/intermediate-ca.key" "${intermediate_subject}" \
  intermediate_ca 1003 "${active_start}" "${active_end}" \
  "${boring_test}/intermediate-ca.pem"
sign \
  "${boring_test}/intermediate-ca.pem" "${boring_test}/intermediate-ca.key" \
  "${boring_test}/key.pem" "${server_subject}" server 1004 \
  "${active_start}" "${active_end}" \
  "${boring_test}/cert-with-intermediate.pem"
self_sign \
  "${boring_test}/root-ca-2.key" \
  "/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd 2" \
  expired_root_ca 390C8A4D05C730A5D98307398A4B556642FB85FC \
  "${expired_start}" "${expired_end}" \
  "${boring_test}/root-ca-2.pem"
sign \
  "${boring_test}/root-ca-2.pem" "${boring_test}/root-ca-2.key" \
  "${boring_test}/root-ca.key" "${root_subject}" root_ca 2001 \
  "${active_start}" "${active_end}" "${boring_test}/root-ca-cross.pem"

# Path length chain modeling a self-issued CA key rollover. Existing fixture
# keys are reused because key uniqueness outside the rollover pair is not part
# of the behavior under test.
self_sign \
  "${boring_test}/root-ca.key" "${path_len_root_subject}" root_ca 4000 \
  "${active_start}" "${active_end}" \
  "${boring_test}/path-len-rollover-root.pem"
sign \
  "${boring_test}/path-len-rollover-root.pem" \
  "${boring_test}/root-ca.key" "${boring_test}/root-ca-2.key" \
  "${path_len_int2_subject}" path_len_ca_1 4001 \
  "${active_start}" "${active_end}" \
  "${boring_test}/path-len-rollover-int2.pem"
sign \
  "${boring_test}/path-len-rollover-root.pem" \
  "${boring_test}/root-ca.key" "${boring_test}/root-ca-2.key" \
  "${path_len_int2_subject}" intermediate_ca 4002 \
  "${active_start}" "${active_end}" \
  "${boring_test}/path-len-rollover-int2-pathlen0.pem"
sign \
  "${boring_test}/path-len-rollover-int2.pem" \
  "${boring_test}/root-ca-2.key" "${boring_test}/intermediate-ca.key" \
  "${path_len_int2_subject}" path_len_ca_1 4003 \
  "${active_start}" "${active_end}" \
  "${boring_test}/path-len-rollover-rollover.pem"
sign \
  "${boring_test}/path-len-rollover-int2.pem" \
  "${boring_test}/root-ca-2.key" "${boring_test}/intermediate-ca.key" \
  "${path_len_int2_subject}" intermediate_ca 4004 \
  "${active_start}" "${active_end}" \
  "${boring_test}/path-len-rollover-rollover-pathlen0.pem"
sign \
  "${boring_test}/path-len-rollover-rollover.pem" \
  "${boring_test}/intermediate-ca.key" "${boring_test}/key.pem" \
  "${path_len_int1_subject}" root_ca 4005 \
  "${active_start}" "${active_end}" \
  "${boring_test}/path-len-rollover-int1.pem"
sign \
  "${boring_test}/path-len-rollover-int1.pem" \
  "${boring_test}/key.pem" "${boring_test}/root-ca.key" \
  "${path_len_leaf_subject}" server 4006 \
  "${active_start}" "${active_end}" \
  "${boring_test}/path-len-rollover-leaf.pem"

cat "${boring_ssl_test}/cert.pem" "${boring_test}/root-ca.pem" \
  >"${boring_test}/certs.pem"

cert_sha1="$(certificate_sha1 "${boring_ssl_test}/cert.pem")"
root_ca_sha1="$(certificate_sha1 "${boring_test}/root-ca.pem")"
cert_serial="$(openssl x509 -in "${boring_ssl_test}/cert.pem" -noout -serial |
  awk -F= '{ print tolower($2) }')"
cert_not_before="$(openssl x509 -in "${boring_ssl_test}/cert.pem" \
  -noout -startdate | cut -d= -f2-)"
cert_not_after="$(openssl x509 -in "${boring_ssl_test}/cert.pem" \
  -noout -enddate | cut -d= -f2-)"
cert_signature="$(certificate_signature "${boring_ssl_test}/cert.pem")"

cat >"${boring_ssl_test}/cert_fixture.rs" <<EOF
// @generated by scripts/generate-cert.sh; do not edit.

pub const VERIFY_TIME: boring_sys::time_t = ${verify_time};
pub const CERT_SHA1: &str = "${cert_sha1}";
pub const ROOT_CA_SHA1: &str = "${root_ca_sha1}";
pub const CERT_SERIAL: &str = "${cert_serial}";
pub const CERT_NOT_BEFORE: &str = "${cert_not_before}";
pub const CERT_NOT_AFTER: &str = "${cert_not_after}";
pub const CERT_SIGNATURE: &str = "${cert_signature}";
EOF

# Hyper uses its package-specific leaf key and the shared Boring test CA key.
self_sign \
  "${boring_test}/root-ca.key" "${root_subject}" root_ca 3000 \
  "${active_start}" "${active_end}" "${hyper_test}/root-ca.pem"
sign \
  "${hyper_test}/root-ca.pem" "${boring_test}/root-ca.key" \
  "${hyper_test}/key.pem" "${server_subject}" server 3001 \
  "${active_start}" "${active_end}" "${hyper_test}/cert.pem"
write_verify_time_fixture "${workspace_root}/hyper-boring/tests/common/cert_fixture.rs"

# Tokio intentionally uses one self-signed localhost certificate as its CA and
# server identity.
self_sign \
  "${tokio_test}/key.pem" \
  "/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd/CN=localhost" \
  localhost_ca 1000 "${active_start}" "${active_end}" \
  "${tokio_test}/cert.pem"
write_verify_time_fixture "${tokio_test}/common/cert_fixture.rs"

chmod 0644 \
  "${boring_ssl_test}/cert.pem" \
  "${boring_ssl_test}/cert_fixture.rs" \
  "${boring_test}/cert-wildcard.pem" \
  "${boring_test}/cert-with-intermediate.pem" \
  "${boring_test}/certs.pem" \
  "${boring_test}/intermediate-ca.pem" \
  "${boring_test}/path-len-rollover-int1.pem" \
  "${boring_test}/path-len-rollover-int2.pem" \
  "${boring_test}/path-len-rollover-int2-pathlen0.pem" \
  "${boring_test}/path-len-rollover-leaf.pem" \
  "${boring_test}/path-len-rollover-rollover.pem" \
  "${boring_test}/path-len-rollover-rollover-pathlen0.pem" \
  "${boring_test}/path-len-rollover-root.pem" \
  "${boring_test}/root-ca.pem" \
  "${boring_test}/root-ca-2.pem" \
  "${boring_test}/root-ca-cross.pem" \
  "${hyper_test}/cert.pem" \
  "${workspace_root}/hyper-boring/tests/common/cert_fixture.rs" \
  "${hyper_test}/root-ca.pem" \
  "${tokio_test}/cert.pem" \
  "${tokio_test}/common/cert_fixture.rs"
