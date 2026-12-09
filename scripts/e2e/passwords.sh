#!/usr/bin/env bash
# shellcheck shell=bash
#
# passwords.sh - cases P1..P4: how K8SJKS / K8SPKCS12 choose the keystore password, through Command.
#
# Each case creates one store over a keystore secret it prepared in <prefix>-pw, waits for the store's
# first inventory (the keystore must open), then Adds leaf3 with its key and checks the secret: the
# keystore opens with the expected password, holds leaf1 and leaf3, and no password was written anywhere.
#
#   P1  PasswordIsK8SSecret=true, password in the keystore's own secret (PasswordFieldName=password)
#   P2  StorePasswordPath names a separate password secret
#   P3  upgrade case: the own-secret field is stale, the keystore opens with the Command password
#       (1.3.0 and 2.0.1 used the Command password here; the store must keep working)
#   P4  upgrade case: StorePasswordPath names a secret that does not exist, Command supplies the password
#       (1.3.0 never read the secret then; the store must keep working and the secret must not appear)
#
# Sub-IDs: a = JKS inventory, b = JKS Add, c = PKCS12 inventory, d = PKCS12 Add.
# The stores run one at a time: several jobs completing together can leave a job in Command's queue
# (see the README, "Known limits"), and these cases must not depend on that.
#
# Needs: fixtures.sh has run (the test PKI). The K8SJKS/K8SPKCS12 store types in Command must define
# PasswordIsK8SSecret, PasswordFieldName and StorePasswordPath (run-all.sh checks every store type
# against integration-manifest.json first); without them every case is SKIPped with the reason.
PHASE=passwords
# shellcheck source=scripts/e2e/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
e2e_init "$@"; e2e_no_extra
lab_require_command
resolve_lab

NS=$NS_PW
CM=$PREFIX-pw
P=$WORK/pki
SECRET_PW_FILE=$WORK/state/pw-secret.pw
STALE_PW_FILE=$WORK/state/pw-stale.pw

# ------------------------------------------------------------- helpers ------
# ks_build TYPE PWFILE OUT : a keystore holding leaf1 (with its key), protected by the password in PWFILE
ks_build() {
  local type=$1 pwf=$2 out=$3 tmp
  tmp=$(mktemp "$TMPD/ks.XXXXXX")
  openssl pkcs12 -export -inkey "$P/leaf1.key" -in "$P/leaf1.crt" -name leaf1 -out "$tmp" -passout "file:$pwf" 2>/dev/null \
    || { rm -f "$tmp"; return 1; }
  if [ "$type" = JKS ]; then
    rm -f "$out"
    keytool -importkeystore -srckeystore "$tmp" -srcstoretype PKCS12 -srcstorepass:file "$pwf" \
      -destkeystore "$out" -deststoretype JKS -deststorepass:file "$pwf" -destkeypass:file "$pwf" -noprompt >/dev/null 2>&1 \
      || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
  else
    mv "$tmp" "$out"
  fi
  [ -s "$out" ]
}

# ks_aliases_pw FILE TYPE PWFILE : "alias" lines when the keystore opens with that password (nothing otherwise)
ks_aliases_pw() {
  [ -s "$1" ] || return 0
  keytool -list -keystore "$1" -storetype "$2" -storepass:file "$3" 2>/dev/null \
    | sed -nE 's/^([^,]+), .*, (PrivateKeyEntry|trustedCertEntry),?.*$/\1/p' | sort | csv
}

# sha_field NS NAME FIELD : sha256 of a secret field ("absent" when the secret or the field is missing)
sha_field() {
  local f; f=$(mktemp "$TMPD/fld.XXXXXX")
  if sec_json "$1" "$2" | jq -e --arg k "$3" '.data | has($k)' >/dev/null 2>&1; then
    sec_field "$1" "$2" "$3" "$f"; shasum -a 256 < "$f" | cut -d' ' -f1
  else
    printf 'absent'
  fi
  rm -f "$f"
}

# put_secret NAME FIELD=FILE... : create the labelled Opaque secret NAME in $NS from files
put_secret() {
  local name=$1; shift
  local args=() kv
  for kv in "$@"; do args+=(--from-file="$kv"); done
  lab_kubectl -n "$NS" create secret generic "$name" "${args[@]}" --dry-run=client -o json | apply_labelled \
    || die "could not create secret $NS/$name"
}

# run_case ID_BASE TYPE MODE : one store, its inventory, an Add of leaf3, and the checks
run_case() {
  local base=$1 type=$2 mode=$3 t field name storetype props expect_pw sid pwsecret inv_id add_id body r keys_before keys_after
  t=$(printf '%s' "$type" | tr '[:upper:]' '[:lower:]')
  if [ "$type" = JKS ]; then field=keystore.jks storetype=K8SJKS inv_id=${base}a add_id=${base}b
  else field=keystore.pfx storetype=K8SPKCS12 inv_id=${base}c add_id=${base}d; fi
  name=pw-$mode-$t
  pwsecret=""
  case $mode in
    same)   expect_pw=$SECRET_PW_FILE; props='{"PasswordIsK8SSecret":"true","PasswordFieldName":"password"}' ;;
    path)   expect_pw=$SECRET_PW_FILE; pwsecret=$name-pw
            props=$(jq -nc --arg p "$NS/$pwsecret" '{PasswordIsK8SSecret:"true",PasswordFieldName:"password",StorePasswordPath:$p}') ;;
    stale)  expect_pw=$KSPW_FILE; props='{"PasswordIsK8SSecret":"true","PasswordFieldName":"password"}' ;;
    nopath) expect_pw=$KSPW_FILE; pwsecret=$name-missing
            props=$(jq -nc --arg p "$NS/$pwsecret" '{PasswordIsK8SSecret:"true",PasswordFieldName:"password",StorePasswordPath:$p}') ;;
  esac
  # CertificateDataFieldName is required for K8SPKCS12 stores; set it for both types to the field the case uses
  props=$(printf '%s' "$props" | jq -c --arg ns "$NS" --arg n "$name" --arg f "$field" \
    '. + {KubeNamespace:$ns,KubeSecretName:$n,CertificateDataFieldName:$f,IncludeCertChain:"false"}')
  local desc
  case $mode in
    same)   desc="$storetype, password in the keystore's own secret" ;;
    path)   desc="$storetype, StorePasswordPath secret" ;;
    stale)  desc="$storetype, stale own-secret field, Command password opens it" ;;
    nopath) desc="$storetype, StorePasswordPath secret missing, Command password set" ;;
  esac

  if dry; then
    dsay "prepare secret $NS/$name ($field${pwsecret:+, password secret $pwsecret}), create store type=$storetype props=$props, wait for its inventory, Add leaf3"
    verdict "$inv_id" 1 "$desc: inventory opens the keystore" "inventory Success; $field/leaf1 with key" ""
    verdict "$add_id" 1 "$desc: Add keeps the password and writes none" "Add Success; keystore opens with the expected password and holds leaf1,leaf3; password fields and secrets unchanged" ""
    return 0
  fi

  # the keystore secret (and the password secret for P2)
  local ksfile=$TMPD/$name.ks
  ks_build "$type" "$expect_pw" "$ksfile" || die "could not build the $type keystore for $name"
  case $mode in
    same)  put_secret "$name" "$field=$ksfile" "password=$SECRET_PW_FILE" ;;
    stale) put_secret "$name" "$field=$ksfile" "password=$STALE_PW_FILE" ;;
    *)     put_secret "$name" "$field=$ksfile" ;;
  esac
  [ "$mode" = path ] && put_secret "$pwsecret" "password=$SECRET_PW_FILE"
  keys_before=$(sec_keys "$NS" "$name" | csv)
  local field_sha_before pw_sha_before
  field_sha_before=$(sha_field "$NS" "$name" password)
  pw_sha_before=$([ -n "$pwsecret" ] && sha_field "$NS" "$pwsecret" password || printf -- '-')

  # the store; its first inventory is scheduled with it (CreateIfMissing=false)
  batch_begin
  sid=$(mk_store "$CM" "$NS/$name" "$storetype" "$props" yes false) || die "could not create store $name: $(api_reason)"
  state_set "sid.pw.$name" "$sid"
  job_register "inv.$name" "$CM" "$NS/$name" 'Inventory$'
  batch_wait
  r=$(job_result "inv.$name")
  if [ "$r" != Success ]; then
    verdict "$inv_id" 0 "$desc: inventory opens the keystore" "inventory Success" "job=$r message='$(job_message "inv.$name" | cut -c1-200)'"
  else
    inv_check "$inv_id" "$desc: inventory opens the keystore" "$sid" "$field/leaf1|yes|leaf1"
  fi

  # Add leaf3 with its key
  batch_begin
  body=$(mktemp "$TMPD/add.XXXXXX")
  jq -n --arg s "$sid" --argjson c "$(cid leaf3)" --rawfile pw "$KSPW_FILE" \
    '{CertificateId:$c, CertificateStores:[{CertificateStoreId:$s, Overwrite:false, IncludePrivateKey:true, Alias:"leaf3", PfxPassword:$pw}], Schedule:{Immediate:true}}' > "$body"
  if api POST /CertificateStores/Certificates/Add "$body" >/dev/null; then
    job_register "add.$name" "$CM" "$NS/$name" 'Management$'
    batch_wait
    r=$(job_result "add.$name")
  else
    r="Refused ($(api_reason | cut -c1-160))"
  fi
  rm -f "$body"
  sec_field "$NS" "$name" "$field" "$ksfile"
  local aliases field_sha_after pw_sha_after missing_now=no ok=0
  aliases=$(ks_aliases_pw "$ksfile" "$type" "$expect_pw")
  keys_after=$(sec_keys "$NS" "$name" | csv)
  field_sha_after=$(sha_field "$NS" "$name" password)
  pw_sha_after=$([ -n "$pwsecret" ] && sha_field "$NS" "$pwsecret" password || printf -- '-')
  [ "$mode" = nopath ] && sec_exists "$NS" "$pwsecret" && missing_now=yes
  [ "$r" = Success ] && [ "$aliases" = "leaf1,leaf3" ] && [ "$keys_after" = "$keys_before" ] \
    && [ "$field_sha_after" = "$field_sha_before" ] && [ "$pw_sha_after" = "$pw_sha_before" ] && [ "$missing_now" = no ] && ok=1
  verdict "$add_id" "$ok" "$desc: Add keeps the password and writes none" \
    "Add Success; keystore opens with the expected password and holds leaf1,leaf3; secret fields [$keys_before] and password values unchanged${pwsecret:+; $pwsecret not created when missing}" \
    "job=$r aliases(with expected password)=${aliases:-<does not open>} fields=[$keys_after] own-field-changed=$([ "$field_sha_after" = "$field_sha_before" ] && echo no || echo yes) password-secret-changed=$([ "$pw_sha_after" = "$pw_sha_before" ] && echo no || echo yes)$([ "$mode" = nopath ] && echo " missing-secret-created=$missing_now") $(job_message "add.$name" | cut -c1-160)"
}

# -------------------------------------------------------------- setup ------
if ! dry; then
  missing=$(store_type_missing_props K8SJKS PasswordIsK8SSecret PasswordFieldName StorePasswordPath; store_type_missing_props K8SPKCS12 PasswordIsK8SSecret PasswordFieldName StorePasswordPath) \
    || die "could not read the store types from Command: $(api_reason)"
  if [ -n "$missing" ]; then
    why="Command's store types lack properties from integration-manifest.json: $(printf '%s' "$missing" | csv); update them (see the README, 'Store types')"
    for id in P1a P1b P1c P1d P2a P2b P2c P2d P3a P3b P3c P3d P4a P4b P4c P4d; do skip "$id" "password mode case" "$why"; done
    finish
  fi
  [ -s "$P/leaf1.key" ] && [ -s "$P/leaf1.crt" ] || die "test PKI not found in $P; run fixtures.sh first"
  [ -s "$SECRET_PW_FILE" ] || ( umask 077; openssl rand -hex 12 | tr -d '\n' > "$SECRET_PW_FILE" )
  [ -s "$STALE_PW_FILE" ] || ( umask 077; openssl rand -hex 12 | tr -d '\n' > "$STALE_PW_FILE" )
fi
mk_namespace "$NS" || die "could not create namespace $NS"
say "-- importing leaf3 into Command (the certificate each case adds)"
cert_import leaf3 pfx || die "could not import leaf3 into Command"

say "-- P1 password in the keystore's own secret"
run_case P1 JKS same;    run_case P1 PKCS12 same
say "-- P2 StorePasswordPath secret"
run_case P2 JKS path;    run_case P2 PKCS12 path
say "-- P3 stale own-secret field (upgrade): the Command password opens the keystore"
run_case P3 JKS stale;   run_case P3 PKCS12 stale
say "-- P4 missing StorePasswordPath secret (upgrade): the Command password opens the keystore"
run_case P4 JKS nopath;  run_case P4 PKCS12 nopath

finish
