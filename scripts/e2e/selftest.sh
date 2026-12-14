#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC1091,SC2030,SC2031  # lib.sh is sourced inside subshells on purpose; variables set there must not leak
#
# selftest.sh - offline self-test of the suite's own safety nets. Needs no lab, no Command,
# no cluster: curl, kubectl and kfclab are replaced by mocks on PATH. Run it after changing
# lib.sh, cleanup.sh or any helper that schedules a job:
#
#   scripts/e2e/selftest.sh
#
# What it proves
#   - cleanup FAILS CLOSED: with a Command that cannot be reached (HTTP 000), answers HTTP
#     500, answers something that is not a list, or gives no token, cleanup exits non-zero
#     and never prints "verified" (the first real run printed "verified" after it could not
#     reach Command at all)
#   - the same for an unreachable cluster
#   - the positive control: a reachable, empty lab does end in "verified" with exit 0
#   - a missing scratch dir is recreated, and a child phase does not remove its parent's
#     scratch space
#   - a rejected scheduling request is a FAIL at once with Command's reason, and three in a
#     row abort the phase
#   - --dry-run makes no external call at all
set -u -o pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/e2e-selftest.XXXXXX") || exit 2
trap 'rm -rf "$T"' EXIT
FAILS=0
ok()   { printf 'ok    %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILS=$((FAILS + 1)); }

# ---- mocks -------------------------------------------------------------------
mkdir -p "$T/bin"
cat > "$T/bin/curl" <<'EOF'
#!/usr/bin/env bash
# mock curl: MOCK_CURL = down | http500 | notarray | empty | rejected | history
out=""; method=GET; url=""
while [ $# -gt 0 ]; do
  case $1 in
    -o) out=$2; shift 2 ;;
    -X) method=$2; shift 2 ;;
    -w|-H|--data|--cacert|-K) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
cat > /dev/null
printf '%s %s\n' "$method" "$url" >> "$MOCK_LOG"
case ${MOCK_CURL:-down} in
  down)     printf '000'; exit 7 ;;
  http500)  printf '{"Message":"boom"}' > "$out"; printf '500' ;;
  notarray) printf '{}' > "$out"; printf '200' ;;
  empty)    printf '[]' > "$out"; printf '200' ;;
  rejected) printf '{"ErrorCode":"0xA0110010","Message":"Jobs could not be scheduled.","FailedOperations":[{"Identifier":"x","Reason":"No private key could be found for the given certificate"}]}' > "$out"; printf '400' ;;
  history)  case $url in *JobHistory*) cp "$MOCK_HIST" "$out" ;; *) printf '{}' > "$out" ;; esac; printf '200' ;;
  # an empty lab except for the run's trust bundle (id 7), which is gone once it has been deleted
  tb)       case "$method $url" in
              "DELETE "*/TrustBundles/7) touch "$MOCK_TB_GONE"; : > "$out"; printf '204' ;;
              "GET "*/TrustBundles*) if [ -e "$MOCK_TB_GONE" ]; then printf '[]' > "$out"
                                     else printf '[{"Id":7,"Name":"e2e-selftest-test-pki"},{"Id":8,"Name":"someone-else"}]' > "$out"; fi; printf '200' ;;
              *) printf '[]' > "$out"; printf '200' ;;
            esac ;;
  # Command before 26.x: an empty lab without a /TrustBundles endpoint (HTTP 404)
  tb404)    case "$method $url" in
              *"/TrustBundles"*) printf '{"Message":"Not Found"}' > "$out"; printf '404' ;;
              *) printf '[]' > "$out"; printf '200' ;;
            esac ;;
  # the trust bundle list is refused (HTTP 403); everything else is an empty lab
  tb403)    case "$method $url" in
              *"/TrustBundles"*) printf '{"Message":"Forbidden"}' > "$out"; printf '403' ;;
              *) printf '[]' > "$out"; printf '200' ;;
            esac ;;
  # Command's store types are the file MOCK_ST
  stypes)   case $url in *CertificateStoreTypes*) cp "$MOCK_ST" "$out" ;; *) printf '[]' > "$out" ;; esac; printf '200' ;;
esac
EOF
cat > "$T/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
printf 'kubectl %s\n' "$*" >> "$MOCK_LOG"
[ "${MOCK_KUBE:-ok}" = down ] && { echo "Unable to connect to the server" >&2; exit 1; }
case "$*" in
  *"get --raw"*query_range*)
    n=$(cat "$MOCK_LOKI_DIR/n" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$MOCK_LOKI_DIR/n"
    cat "$MOCK_LOKI_DIR/page$n.json" ;;
esac
exit 0
EOF
cat > "$T/bin/kfclab" <<'EOF'
#!/usr/bin/env bash
printf 'kfclab %s\n' "$*" >> "$MOCK_LOG"
exit 0
EOF
chmod +x "$T/bin/curl" "$T/bin/kubectl" "$T/bin/kfclab"

export MOCK_LOG=$T/calls.log
export PATH=$T/bin:$PATH
export E2E_KUBE_CONTEXT=selftest-ctx E2E_COMMAND_URL=https://command.invalid/KeyfactorAPI
export E2E_TOKEN_CMD='printf "a.b.c"' E2E_UO_NAME=selftest-uo E2E_JOB_TIMEOUT=2 E2E_JOB_POLL=1
export E2E_KFCLAB_SPEC=$T/spec.yaml E2E_EXT_BUILD_PATH=$T/build   # only named, never read (dry run, no staging)
unset E2E_ENV_FILE E2E_CA_CERT E2E_KUBECONFIG
P=e2e-selftest

# run_cleanup CURLMODE KUBEMODE [extra env assignments...] -> output in $T/out, status in $RC
run_cleanup() {
  local cm=$1 km=$2; shift 2
  rm -rf "$T/work"; : > "$MOCK_LOG"
  env MOCK_CURL="$cm" MOCK_KUBE="$km" "$@" "$HERE/cleanup.sh" --prefix "$P" --workdir "$T/work" > "$T/out" 2>&1
  RC=$?
}

expect_cleanup_fails() { # DESC CURLMODE KUBEMODE [env...]
  local d=$1; shift
  run_cleanup "$@"
  if [ "$RC" -ne 0 ] && ! grep -q 'cleanup verified' "$T/out"; then ok "cleanup fails closed: $d (exit $RC)"
  else fail "cleanup must fail and never say 'verified': $d (exit $RC)"; sed 's/^/        /' "$T/out" | tail -5; fi
}

export MOCK_TB_GONE=$T/tb.gone
rm -f "$MOCK_TB_GONE"
run_cleanup tb ok
if [ "$RC" -eq 0 ] && grep -q 'cleanup verified' "$T/out" \
   && grep -qx 'DELETE https://command.invalid/KeyfactorAPI/TrustBundles/7' "$MOCK_LOG" \
   && ! grep -q 'TrustBundles/8' "$MOCK_LOG"; then
  ok "cleanup deletes the run's trust bundle (and only that one), then verifies it is gone"
else fail "cleanup must delete trust bundle 7 only (exit $RC)"; grep TrustBundles "$MOCK_LOG" | sed 's/^/        /'; fi

run_cleanup tb404 ok
if [ "$RC" -eq 0 ] && grep -q 'cleanup verified' "$T/out" && ! grep -q 'DELETE .*/TrustBundles' "$MOCK_LOG"; then
  ok "cleanup on a Command without trust bundles (HTTP 404, before 26.x) treats it as none and verifies"
else fail "cleanup must treat a /TrustBundles 404 as no bundle (exit $RC)"; tail -5 "$T/out" | sed 's/^/        /'; fi

expect_cleanup_fails "trust bundle list refused (HTTP 403)"  tb403  ok
run_cleanup tb403 ok E2E_CHAIN_CHECK=off
if [ "$RC" -eq 0 ] && grep -q 'cleanup verified' "$T/out" && ! grep -q '/TrustBundles' "$MOCK_LOG"; then
  ok "cleanup with E2E_CHAIN_CHECK=off and no bundle recorded skips the trust bundle step"
else fail "cleanup with E2E_CHAIN_CHECK=off must not need the trust bundle API (exit $RC)"; tail -5 "$T/out" | sed 's/^/        /'; fi

expect_cleanup_fails "Command unreachable (HTTP 000)"        down   ok
expect_cleanup_fails "Command answers HTTP 500"              http500 ok
expect_cleanup_fails "Command answers something not a list"  notarray ok
expect_cleanup_fails "no API token"                          empty  ok E2E_TOKEN_CMD=false
expect_cleanup_fails "cluster unreachable"                   empty  down

run_cleanup empty ok
if [ "$RC" -eq 0 ] && grep -q 'cleanup verified' "$T/out"; then ok "positive control: an empty, reachable lab ends in 'verified' (exit 0)"
else fail "positive control: expected 'verified' and exit 0 (exit $RC)"; tail -5 "$T/out"; fi

# ---- store types ---------------------------------------------------------------
# store_types_check: Command's store types must define every property of integration-manifest.json
MF=$HERE/../../integration-manifest.json
export MOCK_ST=$T/stypes.json
jq '[.about.orchestrator.store_types[] | {ShortName, Properties: ([.Properties[] | {Name}] + [{Name:"ServerUseSsl"}])}]' "$MF" > "$T/stypes-ok.json"
jq 'map(if .ShortName == "K8SJKS" then .Properties |= map(select(.Name != "PasswordIsK8SSecret")) else . end)' "$T/stypes-ok.json" > "$T/stypes-gap.json"
st_check() { # MODE-FILE [env...] -> output in $T/st.out, status in $RC
  local f=$1; shift
  cp "$f" "$MOCK_ST"
  ( export MOCK_CURL=stypes "$@"; PHASE=selftest; . "$HERE/lib.sh"; e2e_init --prefix "$P" --workdir "$T/wst"; store_types_check ) > "$T/st.out" 2>&1
  RC=$?
  rm -rf "$T/wst"
}
st_check "$T/stypes-ok.json"
if [ "$RC" -eq 0 ] && grep -q 'store types match' "$T/st.out"; then ok "store types that define every manifest property pass the check (extra properties allowed)"
else fail "store types matching the manifest must pass (exit $RC)"; tail -3 "$T/st.out" | sed 's/^/        /'; fi
st_check "$T/stypes-gap.json"
if [ "$RC" -ne 0 ] && grep -q 'K8SJKS.PasswordIsK8SSecret' "$T/st.out"; then ok "a store type missing a manifest property fails the check and names it (K8SJKS.PasswordIsK8SSecret)"
else fail "a missing manifest property must fail the check and be named (exit $RC)"; tail -3 "$T/st.out" | sed 's/^/        /'; fi
st_check "$T/stypes-gap.json" E2E_STORE_TYPE_CHECK=warn
if [ "$RC" -eq 0 ] && grep -q 'K8SJKS.PasswordIsK8SSecret' "$T/st.out"; then ok "E2E_STORE_TYPE_CHECK=warn reports the gap and goes on"
else fail "E2E_STORE_TYPE_CHECK=warn must report and not fail (exit $RC)"; fi

# ---- scratch dir ---------------------------------------------------------------
# a child phase (cleanup.sh -> stage-extension.sh) must not remove its parent's scratch space
# shellcheck source=scripts/e2e/lib.sh
(
  PHASE=selftest
  . "$HERE/lib.sh"
  e2e_init --prefix "$P" --workdir "$T/w2"
  parent_tmp=$TMPD
  bash -c '. "$1/lib.sh"; PHASE=child; e2e_init --prefix "$2" --workdir "$3"' _ "$HERE" "$P" "$T/w2" > /dev/null 2>&1
  [ -d "$parent_tmp" ] || exit 1
  # and a vanished scratch dir is recreated instead of breaking every API call
  rm -rf "$T/w2/tmp"
  export MOCK_CURL=empty
  api GET /Agents > /dev/null || exit 2
  [ -d "$parent_tmp" ] || exit 3
) > /dev/null 2>&1
case $? in
  0) ok "a child phase leaves the parent's scratch dir alone; a vanished scratch dir is recreated" ;;
  *) fail "scratch dir handling (code $?)" ;;
esac

# ---- scheduling guard ----------------------------------------------------------
sched_out=$(
  PHASE=selftest
  . "$HERE/lib.sh"
  e2e_init --prefix "$P" --workdir "$T/w3" > /dev/null
  export MOCK_CURL=rejected E2E_MAX_REJECTS=3
  for i in 1 2 3 4 5; do
    api POST /CertificateStores/Certificates/Add > /dev/null 2>&1
    sched_fail "w1.X$i" "Add leaf to store 'x$i'" 2>/dev/null
  done
  echo "NOT REACHED"
) 2>&1
rc=$?
if [ "$rc" -eq 1 ] && ! printf '%s' "$sched_out" | grep 'NOT REACHED' >/dev/null \
   && [ "$(printf '%s\n' "$sched_out" | grep -c '^FAIL ')" -eq 3 ] \
   && printf '%s' "$sched_out" | grep 'No private key could be found' >/dev/null \
   && printf '%s' "$sched_out" | grep 'ABORTING phase' >/dev/null; then
  ok "rejected requests: FAIL with Command's reason, phase aborted after 3 in a row (exit 1)"
else
  fail "scheduling guard (exit $rc)"; printf '%s\n' "$sched_out" | tail -8
fi

# ---- expect-rejection mode -------------------------------------------------------
# A case whose expected outcome is a refusal passes when EITHER Command rejects at scheduling
# (4xx: recorded as the job result "Refused", not a FAIL, the abort streak is left alone) OR the
# job runs and fails with the extension's message. It must still fail when the request is
# accepted and succeeded. A 5xx is no refusal.
ref_out=$(
  PHASE=selftest
  . "$HERE/lib.sh"
  e2e_init --prefix "$P" --workdir "$T/w4" > /dev/null
  export MOCK_CURL=rejected E2E_MAX_REJECTS=3
  api POST /CertificateStores/Certificates/Add > /dev/null 2>&1
  sched_fail "r1" "Add a" 2>/dev/null
  sched_fail "r2" "Add b" 2>/dev/null
  sched_refused "rr" "Add c" 2>/dev/null          # expected refusal: neither a FAIL nor part of the streak
  echo "AFTER-REFUSAL streak=$SCHED_STREAK fails=$N_FAIL result=$(job_result rr) layer=$(refusal_layer rr)"
  refused_ok rr 'already exists' && echo "REFUSED-AT-SCHEDULING-OK"
  # the job ran and the extension refused
  jq -n '{Result:"Failure",Status:"CompletedWillRetry",Message:"Secret x already exists. Set overwrite=true to replace."}' > "$WORK/jobs/ext.json"
  refused_ok ext 'already exists' && echo "REFUSED-BY-EXTENSION-OK layer=$(refusal_layer ext)"
  # failed for some other reason, or succeeded (the existing alias was replaced): NOT a refusal
  jq -n '{Result:"Failure",Message:"Kubernetes API timeout"}' > "$WORK/jobs/other.json"
  refused_ok other 'already exists' || echo "OTHER-FAILURE-NOT-A-REFUSAL"
  jq -n '{Result:"Success",Status:"Completed",Message:""}' > "$WORK/jobs/ok.json"
  refused_ok ok 'already exists' || echo "SUCCESS-NOT-A-REFUSAL layer=$(refusal_layer ok)"
  # the third REAL rejection in a row still aborts, so the refusal did not reset or advance the streak
  sched_fail "r3" "Add d" 2>/dev/null
  echo "NOT REACHED"
) 2>&1
ref_rc=$?
if [ "$ref_rc" -eq 1 ] \
   && printf '%s' "$ref_out" | grep 'AFTER-REFUSAL streak=2 fails=2 result=Refused layer=command-scheduling' >/dev/null \
   && printf '%s' "$ref_out" | grep 'REFUSED-AT-SCHEDULING-OK' >/dev/null \
   && printf '%s' "$ref_out" | grep 'REFUSED-BY-EXTENSION-OK layer=extension-job' >/dev/null \
   && printf '%s' "$ref_out" | grep 'OTHER-FAILURE-NOT-A-REFUSAL' >/dev/null \
   && printf '%s' "$ref_out" | grep 'SUCCESS-NOT-A-REFUSAL layer=none' >/dev/null \
   && printf '%s' "$ref_out" | grep 'ABORTING phase' >/dev/null \
   && ! printf '%s' "$ref_out" | grep 'NOT REACHED' >/dev/null \
   && [ "$(printf '%s\n' "$ref_out" | grep -c '^FAIL ')" -eq 3 ]; then
  ok "expect-rejection mode: Command's 4xx and the extension's failure both count as a refusal, a success or another failure does not, and an expected refusal stays out of the abort streak"
else
  fail "expect-rejection mode (exit $ref_rc)"; printf '%s\n' "$ref_out" | tail -12
fi

h500=$(
  PHASE=selftest
  . "$HERE/lib.sh"
  e2e_init --prefix "$P" --workdir "$T/w5" > /dev/null
  export MOCK_CURL=http500 E2E_MAX_REJECTS=3
  api POST /CertificateStores/Certificates/Add > /dev/null 2>&1
  sched_refused "r5" "Add e" 2>/dev/null
  echo "RESULT=$(job_result r5) fails=$N_FAIL"
) 2>&1
if printf '%s' "$h500" | grep 'RESULT=Rejected fails=1' >/dev/null && printf '%s\n' "$h500" | grep '^FAIL ' >/dev/null; then
  ok "expect-rejection mode: an HTTP 5xx is not a refusal (it is a FAIL)"
else
  fail "expect-rejection mode must not take an HTTP 5xx for a refusal"; printf '%s\n' "$h500" | tail -5
fi

# ---- failed jobs are unscheduled ---------------------------------------------------
# Command re-runs a failed job every ~5 minutes; a retry of a refused Add recreated a secret that
# a later Remove had deleted (first real run, M7). batch_wait unschedules such a job.
export MOCK_HIST=$T/hist.json
jq -n '[{JobHistoryId:5,JobId:"11111111-2222-3333-4444-555555555555",ClientMachine:"cm-x",StorePath:"ns/sec",JobType:"K8SSecretManagement",Status:"CompletedWillRetry",Result:"Failure",Message:"refused"},
        {JobHistoryId:6,JobId:"66666666-2222-3333-4444-555555555555",ClientMachine:"cm-x",StorePath:"ns/other",JobType:"K8SSecretManagement",Status:"Completed",Result:"Success",Message:""}]' > "$MOCK_HIST"
unsched() { # NO_UNSCHEDULE (true|false) -> number of Unschedule calls
  : > "$MOCK_LOG"
  (
    PHASE=selftest
    . "$HERE/lib.sh"
    e2e_init --prefix "$P" --workdir "$T/w6$$$RANDOM" > /dev/null
    export MOCK_CURL=history
    export E2E_NO_UNSCHEDULE=$1
    BATCH_BASE=0
    job_register fail1 cm-x ns/sec 'Management$'
    job_register good1 cm-x ns/other 'Management$'
    batch_wait
    echo "RESULTS $(job_result fail1)/$(job_result good1)"
  ) > "$T/unsched.out" 2>&1
  grep -c 'POST .*OrchestratorJobs/Unschedule' "$MOCK_LOG" || true
}
n_un=$(unsched false)
if [ "$n_un" = 1 ] && grep -q 'RESULTS Failure/Success' "$T/unsched.out"; then
  ok "a failed (CompletedWillRetry) job is unscheduled, a successful one is left alone (1 Unschedule call)"
else
  fail "batch_wait must unschedule exactly the failed job (calls: $n_un)"; tail -5 "$T/unsched.out"
fi
n_un=$(unsched true)
if [ "$n_un" = 0 ]; then ok "E2E_NO_UNSCHEDULE=true keeps Command's retries (0 Unschedule calls)"
else fail "E2E_NO_UNSCHEDULE=true must not unschedule (calls: $n_un)"; fi

# ---- discovery history entries without ClientMachine ---------------------------------
# Command 26.x returns ClientMachine null for discovery jobs (first 26.2.1 run: every discovery case
# timed out). Two K8SNS jobs of this run differ only by schedule time; a third with the same time
# belongs to another orchestrator, and a K8SJKS job shares d1's time. Each must get its own entry.
jq -n '[{JobHistoryId:7,JobId:"77777777-0000-0000-0000-000000000000",ClientMachine:null,StorePath:null,AgentMachine:"other-uo",Schedule:{ExactlyOnce:{Time:"2026-01-01T10:00:00Z"}},JobType:"K8SNSDiscovery",Status:"Completed",Result:"Failure",Message:"other uo"},
        {JobHistoryId:8,JobId:"88888888-0000-0000-0000-000000000000",ClientMachine:null,StorePath:null,AgentMachine:"selftest-uo",Schedule:{ExactlyOnce:{Time:"2026-01-01T10:00:00Z"}},JobType:"K8SNSDiscovery",Status:"Completed",Result:"Success",Message:"d1"},
        {JobHistoryId:9,JobId:"99999999-0000-0000-0000-000000000000",ClientMachine:null,StorePath:null,AgentMachine:"selftest-uo",Schedule:{ExactlyOnce:{Time:"2026-01-01T10:00:01Z"}},JobType:"K8SNSDiscovery",Status:"Completed",Result:"Success",Message:"d2"},
        {JobHistoryId:10,JobId:"aaaaaaaa-0000-0000-0000-000000000000",ClientMachine:null,StorePath:null,AgentMachine:"selftest-uo",Schedule:{ExactlyOnce:{Time:"2026-01-01T10:00:00Z"}},JobType:"K8SJKSDiscovery",Status:"Completed",Result:"Success",Message:"j1"}]' > "$MOCK_HIST"
disc_out=$(
  PHASE=selftest
  . "$HERE/lib.sh"
  e2e_init --prefix "$P" --workdir "$T/w7$$$RANDOM" > /dev/null
  export MOCK_CURL=history E2E_UO_AGENT=selftest-uo E2E_JOB_TIMEOUT=2 E2E_JOB_POLL=1
  BATCH_BASE=0
  job_register d1 "$P-ns-a" "" '^K8SNSDiscovery$' "" 2026-01-01T10:00:00Z
  job_register d2 "$P-ns-b" "" '^K8SNSDiscovery$' "" 2026-01-01T10:00:01Z
  job_register j1 "$P-jks-a" "" '^K8SJKSDiscovery$' "" 2026-01-01T10:00:00Z
  job_register nosched "$P-ns-c" "" '^K8SNSDiscovery$'
  batch_wait
  echo "DISC $(job_message d1)/$(job_message d2)/$(job_message j1)/$(job_result nosched)"
) 2>&1
if printf '%s\n' "$disc_out" | grep -x 'DISC d1/d2/j1/Timeout' >/dev/null; then
  ok "discovery jobs without ClientMachine are matched by agent, job type and schedule time"
else
  fail "discovery history entries without ClientMachine must match by agent + type + schedule time"; printf '%s\n' "$disc_out" | tail -5
fi

# ---- pipefail + an early-exiting grep ----------------------------------------------------
# cleanup refused to delete stores the run owned: `printf ids | grep -qx id` exits on the match, the
# writer gets EPIPE (SIGPIPE ignored under a harness) and pipefail turns the match into a failure.
own_ids=$(i=0; while [ $i -lt 3000 ]; do printf 'id-%05d\n' $i; i=$((i + 1)); done)
own_bad=0
for _ in 1 2 3 4 5; do
  ( trap '' PIPE; set -o pipefail; printf '%s\n' "$own_ids" | grep -x 'id-00000' >/dev/null ) 2>/dev/null || own_bad=$((own_bad + 1))
done
if [ "$own_bad" = 0 ] && ! grep -nE '\|\s*!?\s*grep\s+(-[A-Za-z]*[qmL]|--quiet|--max-count)' "$HERE"/*.sh | grep -v 'selftest.sh' >/dev/null; then
  ok "membership tests survive pipefail with SIGPIPE ignored, and no script pipes into an early-exiting grep"
else
  fail "a piped early-exit grep under pipefail reports a match as a failure (bad=$own_bad)"
fi

# ---- uo-log-loki.sh paging ----------------------------------------------------------
# Loki returns at most 5000 entries per query. Page 1 is full and ends with two entries that
# share a timestamp; page 2 (the next query starts AT that timestamp) repeats them and adds a third
# entry with the same timestamp plus one later entry. Expected: every line exactly once, in order.
export MOCK_LOKI_DIR=$T/loki; mkdir -p "$MOCK_LOKI_DIR"; rm -f "$MOCK_LOKI_DIR"/*
# timestamps are 19-digit strings (as Loki sends them; jq numbers would lose the precision)
TSP=1000000000000   # ts(i) = TSP + (100000 + i)
jq -n --arg p "$TSP" '
  def ts($i): $p + (($i + 100000) | tostring);
  def e($i; $t): [$t, "line \($i)"];
  {status:"success", data:{resultType:"streams", result:[{stream:{}, values:
    ([range(1; 4999) | e(.; ts(.))] + [e(4999; ts(4999)), e(5000; ts(4999))])}]}}' > "$MOCK_LOKI_DIR/page1.json"
jq -n --arg p "$TSP" '
  def ts($i): $p + (($i + 100000) | tostring);
  {status:"success", data:{resultType:"streams", result:[{stream:{}, values:
    [[ts(4999), "line 4999"], [ts(4999), "line 5000"], [ts(4999), "line 5001"], [ts(5000), "line 5002"]]}]}}' > "$MOCK_LOKI_DIR/page2.json"
: > "$MOCK_LOG"
loki_out=$(E2E_LOKI_SERVICE=ns1/loki-svc:3100 E2E_LOKI_QUERY='{pod="p"}' E2E_LOG_SINCE=2026-01-01T00:00:00Z E2E_LOG_UNTIL=2026-01-01T01:00:00Z \
           "$HERE/uo-log-loki.sh" 2>"$T/loki.err"); loki_rc=$?
if [ "$loki_rc" -eq 0 ] \
   && [ "$(printf '%s\n' "$loki_out" | wc -l | tr -d ' ')" -eq 5002 ] \
   && [ "$(printf '%s\n' "$loki_out" | sort | uniq -d | wc -l | tr -d ' ')" -eq 0 ] \
   && [ "$(printf '%s\n' "$loki_out" | sed -n 5001p)" = "line 5001" ] \
   && [ "$(printf '%s\n' "$loki_out" | tail -1)" = "line 5002" ] \
   && grep -q "start=${TSP}104999" "$MOCK_LOG"; then
  ok "uo-log-loki.sh pages through Loki without duplicating or losing entries that share a timestamp"
else
  fail "uo-log-loki.sh paging (exit $loki_rc, $(printf '%s\n' "$loki_out" | wc -l | tr -d ' ') lines)"; head -3 "$T/loki.err"
fi

# ---- dry run -------------------------------------------------------------------
: > "$MOCK_LOG"
for s in fixtures discovery inventory management passwords rbac baseline cleanup; do
  "$HERE/$s.sh" --dry-run --prefix "$P" > /dev/null 2>&1 || fail "dry-run of $s.sh exited non-zero"
done
"$HERE/run-all.sh" --dry-run --prefix "$P" > /dev/null 2>&1 || fail "dry-run of run-all.sh exited non-zero"
if [ ! -s "$MOCK_LOG" ]; then ok "--dry-run made no curl, kubectl or kfclab call in any phase"
else fail "--dry-run made external calls:"; sed 's/^/        /' "$MOCK_LOG" | head -5; fi

echo
if [ "$FAILS" -eq 0 ]; then echo "selftest: all checks passed"; exit 0; fi
echo "selftest: $FAILS check(s) FAILED"; exit 1
