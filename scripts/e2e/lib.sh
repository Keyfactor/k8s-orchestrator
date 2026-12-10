#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # variables set here are consumed by the phase scripts that source this file
#
# lib.sh - shared helpers for the e2e lab suite. Sourced by every phase script.
#
# Conventions
#   - bash 3.2 compatible (macOS /bin/bash): no associative arrays, no mapfile.
#   - `set -x` is never used. No function prints a token, password or key.
#   - Every call that leaves this machine (Command API, kubectl, kfclab) is
#     guarded by --dry-run and prints "[dry-run] would ..." instead.
#   - JSON is handled with jq only.

set -u -o pipefail
# NB: never end a pipeline in `grep -q`. grep -q exits at the first match; the writer then gets
# EPIPE (SIGPIPE is ignored when the suite runs under a harness), and pipefail turns that MATCH
# into a failure. Use `grep ... >/dev/null`, which reads all of its input.

E2E_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export E2E_DIR
# shellcheck source=scripts/e2e/lab-env.sh
. "$E2E_DIR/lab-env.sh"

DRY_RUN=0
PREFIX=${E2E_PREFIX:-e2e-suite}
ONLY=""
WORK=""
WORK_ARG=${E2E_WORKDIR:-}
PHASE=${PHASE:-e2e}
E2E_REST=()
N_PASS=0 N_FAIL=0 N_XFAIL=0 N_XPASS=0 N_SKIP=0 N_REPRO=0 N_NOREPRO=0

# ---------------------------------------------------------------- output ----
say()  { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
dry()  { [ "$DRY_RUN" = 1 ]; }
dsay() { printf '[dry-run] %s\n' "$*"; }
csv()  { paste -sd, - ; }
upper() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }

# ------------------------------------------------------------------ init ----
e2e_usage() {
  cat <<EOF
Usage: ${0##*/} [--prefix NAME] [--dry-run] [--workdir DIR] [--only ID[,ID...]] ${E2E_USAGE_EXTRA:-}

  --prefix NAME   run prefix; every resource this suite creates carries it
                  (default: \$E2E_PREFIX or e2e-suite; must match ^e2e[a-z0-9-]{3,40}\$)
  --dry-run       print what would be done; touches no cluster, Command or UO
  --workdir DIR   scratch directory (default: \${TMPDIR:-/tmp}/e2e-lab-<prefix>)
  --only IDS      comma separated case IDs or globs (e.g. D1,D5,I*); some cases
                  depend on earlier ones, see README.md
  -h, --help      this help
EOF
}

e2e_init() {
  E2E_REST=()
  while [ $# -gt 0 ]; do
    case $1 in
      --prefix)    [ $# -ge 2 ] || die "--prefix needs a value"; PREFIX=$2; shift 2 ;;
      --prefix=*)  PREFIX=${1#*=}; shift ;;
      --dry-run)   DRY_RUN=1; shift ;;
      --workdir)   [ $# -ge 2 ] || die "--workdir needs a value"; WORK_ARG=$2; shift 2 ;;
      --workdir=*) WORK_ARG=${1#*=}; shift ;;
      --only)      [ $# -ge 2 ] || die "--only needs a value"; ONLY=$2; shift 2 ;;
      --only=*)    ONLY=${1#*=}; shift ;;
      -h|--help)   e2e_usage; exit 0 ;;
      *)           E2E_REST+=("$1"); shift ;;
    esac
  done
  # A prefix guards every delete this suite issues, so it must be specific.
  if ! printf '%s' "$PREFIX" | grep -E '^e2e[a-z0-9-]{3,40}$' >/dev/null ||[ "${PREFIX%-}" != "$PREFIX" ]; then
    die "invalid --prefix '$PREFIX': must match ^e2e[a-z0-9-]{3,40}\$ and not end with '-' (it is used in namespace names and as the only delete scope)"
  fi
  NS_A=$PREFIX-a NS_B=$PREFIX-b NS_C=$PREFIX-c NS_IGN=$PREFIX-ign NS_EMPTY=$PREFIX-empty
  NS_M=$PREFIX-m NS_RBAC=$PREFIX-rbac NS_PW=$PREFIX-pw NS_ALL=all
  FIXTURE_NS_RE="^(${PREFIX}-(a|b|c|ign|empty)|all)\$"
  LBL_KEY=e2e-suite LBL_VAL=$PREFIX
  CSR_NAME=$PREFIX-csr1
  if dry; then
    # Dry run: an ephemeral scratch dir, never the real work dir.
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/e2e-dry.XXXXXX")
    TMPD=$WORK/tmp/$$
    trap 'rm -rf "$WORK"' EXIT
  else
    WORK=${WORK_ARG:-${TMPDIR:-/tmp}/e2e-lab-$PREFIX}
    WORK=${WORK%/}
    case $WORK in ""|/|"$HOME") die "refusing to use '$WORK' as the work dir" ;; esac
    if [ -f "$WORK/.e2e-suite-workdir" ]; then
      [ "$(cat "$WORK/.e2e-suite-workdir")" = "$PREFIX" ] || die "work dir $WORK belongs to another prefix"
    elif [ -e "$WORK" ]; then
      # an existing directory is only adopted when it is empty; cleanup.sh deletes the work dir
      [ -d "$WORK" ] && [ -z "$(ls -A "$WORK" 2>/dev/null)" ] && [ "$(cd "$WORK" && pwd)" != "$(pwd)" ] \
        || die "work dir $WORK exists and was not created by this suite; choose another --workdir"
    fi
    # Scratch space is PER PROCESS ($WORK/tmp/<pid>). $WORK is shared with the child phases a
    # script starts (cleanup.sh -> stage-extension.sh) and with scripts running at the same
    # time; a process must only ever remove its own scratch dir, never a shared one.
    TMPD=$WORK/tmp/$$
    trap 'rm -rf "$TMPD"' EXIT
  fi
  # make INT/TERM run the EXIT trap too
  trap 'exit 130' INT
  trap 'exit 143' TERM
  ( umask 077; mkdir -p "$WORK/state" "$TMPD" "$WORK/jobs" "$WORK/pki" ) || die "cannot create the work dir $WORK"
  dry || printf '%s\n' "$PREFIX" > "$WORK/.e2e-suite-workdir"
  RESULTS=$WORK/results.tsv
  KSPW_FILE=$WORK/state/ks.pw
  case $PHASE in e2e) : ;; *) say "== phase: $PHASE  prefix: $PREFIX  dry-run: $DRY_RUN" ;; esac
}

e2e_no_extra() {
  if [ "${#E2E_REST[@]}" -gt 0 ]; then
    die "unknown argument(s): ${E2E_REST[*]} (try --help)"
  fi
}

# want ID : is this case selected by --only ?
want() {
  local id=$1 pat
  [ -z "$ONLY" ] && return 0
  local IFS=,
  for pat in $ONLY; do
    # a pattern selects the case itself and its lettered sub-cases (D11 -> D11a, D11b)
    # shellcheck disable=SC2053
    [[ $id == $pat || $id == ${pat}[a-z] ]] && return 0
  done
  return 1
}

# ----------------------------------------------------------------- state ----
state_set() { printf '%s' "$2" > "$WORK/state/$1"; chmod 600 "$WORK/state/$1" 2>/dev/null || true; }
state_get() { if [ -f "$WORK/state/$1" ]; then cat "$WORK/state/$1"; fi; }

# ------------------------------------------------------------- reporting ----
# verdict ID OK DESC EXPECTED ACTUAL [ISSUE]
#   OK=1 means the observed behaviour is the CORRECT behaviour.
#   without ISSUE: PASS / FAIL.  with ISSUE (known deviation): XFAIL / XPASS.
verdict() {
  local id=$1 ok=$2 desc=$3 exp=$4 act=$5 issue=${6:-} st
  want "$id" || return 0
  if dry; then dsay "assert $id: $desc | expected: $exp${issue:+ (known issue $issue: expected-fail until fixed)}"; return 0; fi
  if [ -n "$issue" ]; then
    if [ "$ok" = 1 ]; then st=XPASS; N_XPASS=$((N_XPASS + 1)); else st=XFAIL; N_XFAIL=$((N_XFAIL + 1)); fi
  else
    if [ "$ok" = 1 ]; then st=PASS; N_PASS=$((N_PASS + 1)); else st=FAIL; N_FAIL=$((N_FAIL + 1)); fi
  fi
  _emit "$st" "$id" "$desc" "$exp" "$act" "$issue"
}

skip() { # ID DESC REASON
  want "$1" || return 0
  if dry; then dsay "skip-capable case $1: $2 ($3)"; return 0; fi
  N_SKIP=$((N_SKIP + 1)); _emit SKIP "$1" "$2" "" "$3" ""
}

# repro ID REPRODUCED DESC EXPECTED_OLD_BEHAVIOUR ACTUAL   (baseline phase)
repro() {
  local id=$1 r=$2 desc=$3 exp=$4 act=$5 st
  want "$id" || return 0
  if dry; then dsay "baseline $id: $desc | old behaviour expected: $exp"; return 0; fi
  if [ "$r" = 1 ]; then st=REPRO; N_REPRO=$((N_REPRO + 1)); else st=NOREPRO; N_NOREPRO=$((N_NOREPRO + 1)); fi
  _emit "$st" "$id" "$desc" "$exp" "$act" ""
}

_emit() { # STATUS ID DESC EXP ACT ISSUE
  local st=$1 id=$2 desc=$3 exp=$4 act=$5 issue=$6 tag=""
  [ -n "$issue" ] && tag=" [known issue $issue]"
  exp=$(printf '%s' "$exp" | tr '\n' ' ' | cut -c1-400)
  act=$(printf '%s' "$act" | tr '\n' ' ' | cut -c1-400)
  printf '%-7s %-7s %s%s\n' "$st" "$id" "$desc" "$tag"
  case $st in
    PASS) : ;;
    *) printf '          expected: %s\n          actual:   %s\n' "$exp" "$act" ;;
  esac
  if [ "$st" = XPASS ]; then
    printf '  !!!!!!  XPASS %s: known issue %s now behaves correctly. Remove the known-issue tag for this case.\n' "$id" "$issue"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$PHASE" "$id" "$st" "$issue" "$desc" "$act" >> "$RESULTS"
}

# expect_eq ID DESC EXPECTED ACTUAL [ISSUE]
expect_eq() {
  local ok=0
  [ "$3" = "$4" ] && ok=1
  verdict "$1" "$ok" "$2" "$3" "$4" "${5:-}"
}

# set_eq ID DESC "expected lines" "actual lines" [ISSUE] : order-insensitive set compare
set_eq() {
  local id=$1 desc=$2 e a ok=0 miss unexp
  e=$(printf '%s\n' "$3" | sed '/^$/d' | sort -u)
  a=$(printf '%s\n' "$4" | sed '/^$/d' | sort -u)
  [ "$e" = "$a" ] && ok=1
  if [ "$ok" = 0 ]; then
    miss=$(comm -23 <(printf '%s\n' "$e") <(printf '%s\n' "$a") | csv)
    unexp=$(comm -13 <(printf '%s\n' "$e") <(printf '%s\n' "$a") | csv)
    verdict "$id" 0 "$desc" "$(printf '%s' "$e" | csv)" "missing=[$miss] unexpected=[$unexp]" "${5:-}"
  else
    verdict "$id" 1 "$desc" "$(printf '%s' "$e" | csv)" "$(printf '%s' "$a" | csv)" "${5:-}"
  fi
}

finish() {
  local rc=0
  if dry; then say "== dry-run complete for phase $PHASE: nothing was executed against any lab system"; exit 0; fi
  if [ $((N_PASS + N_FAIL + N_XFAIL + N_XPASS + N_SKIP + N_REPRO + N_NOREPRO)) -gt 0 ]; then
    say "== $PHASE summary: PASS=$N_PASS FAIL=$N_FAIL XFAIL=$N_XFAIL XPASS=$N_XPASS SKIP=$N_SKIP REPRO=$N_REPRO NOREPRO=$N_NOREPRO"
  fi
  [ "$N_FAIL" -gt 0 ] && rc=1
  if [ "$N_XPASS" -gt 0 ]; then
    say "== NOTE: $N_XPASS known-issue case(s) now PASS unexpectedly (XPASS); the underlying issue looks fixed"
    [ "$E2E_STRICT_XPASS" = true ] && rc=1
  fi
  exit "$rc"
}

# ------------------------------------------------------------------ kube ----
# kube ARGS... : mutating or generic kubectl call; dry-run prints and skips.
kube() {
  if dry; then dsay "kubectl --context <ctx> $*"; return 0; fi
  lab_kubectl "$@"
}
# kube_get ARGS... : read-only call; silent no-op in dry-run.
kube_get() {
  if dry; then return 0; fi
  lab_kubectl "$@"
}

labels_json() { # extra label json merge not needed; plain object
  jq -n --arg k "$LBL_KEY" --arg v "$LBL_VAL" '{($k):$v}'
}

# mk_namespace NAME : create (or adopt) a labelled namespace. Refuses to adopt
# a namespace that exists without OUR label.
mk_namespace() {
  local ns=$1 cur
  if dry; then dsay "create namespace $ns labelled $LBL_KEY=$LBL_VAL"; return 0; fi
  cur=$(lab_kubectl get ns "$ns" -o json 2>/dev/null || true)
  if [ -n "$cur" ]; then
    if [ "$(printf '%s' "$cur" | jq -r --arg k "$LBL_KEY" '.metadata.labels[$k] // ""')" != "$LBL_VAL" ]; then
      die "namespace '$ns' already exists and is not labelled $LBL_KEY=$LBL_VAL; refusing to touch an existing lab resource"
    fi
    return 0
  fi
  lab_kubectl create namespace "$ns" >/dev/null && lab_kubectl label namespace "$ns" "$LBL_KEY=$LBL_VAL" >/dev/null
}

# apply_labelled : stdin = a Secret manifest (json); adds our label and applies
apply_labelled() {
  if dry; then cat >/dev/null; dsay "apply labelled object"; return 0; fi
  jq --arg k "$LBL_KEY" --arg v "$LBL_VAL" '.metadata.labels = ((.metadata.labels // {}) + {($k):$v})' | lab_kubectl apply -f - >/dev/null
}

# ------------------------------------------------------------ command api ---
_tok_file() { printf '%s' "$TMPD/.tok"; }

# tmp_ensure : the per-process scratch dir must exist; recreate it when something removed it
tmp_ensure() {
  [ -d "$TMPD" ] && return 0
  ( umask 077; mkdir -p "$TMPD" ) 2>/dev/null && [ -d "$TMPD" ]
}

# api_token : cached bearer token on stdout. Returns non-zero (never prints a partial token)
# when no token can be obtained. Callers must test the status: `die` inside a command
# substitution would only end that subshell.
api_token() {
  local f; f=$(_tok_file)
  tmp_ensure || { warn "scratch dir $TMPD is missing and cannot be recreated"; return 1; }
  if [ ! -s "$f" ] || [ -n "$(find "$f" -mmin +"$(( (E2E_TOKEN_TTL + 59) / 60 ))" 2>/dev/null)" ]; then
    ( umask 077; lab_token > "$f.new" ) || { rm -f "$f.new"; warn "could not obtain an API token (E2E_TOKEN_CMD)"; return 1; }
    { mv "$f.new" "$f" && chmod 600 "$f"; } || { rm -f "$f.new"; return 1; }
  fi
  [ -s "$f" ] || return 1
  cat "$f"
}

# api METHOD PATH [BODYFILE] : prints the response body; returns 0 on 2xx and non-zero on
# anything else (HTTP 4xx/5xx, HTTP 000 = no response, no token, no scratch dir). The HTTP
# status is left in $TMPD/last_code (000 when no request could be made) and the body of a
# failed request in $TMPD/last_err (subshell safe).
api() {
  local m=$1 p=$2 b=${3:-} out code url tok
  if dry; then
    [ "$m" = GET ] || dsay "$m $p${b:+ (with request body)}"
    return 0
  fi
  url="$E2E_COMMAND_URL$p"
  if ! tmp_ensure; then
    warn "API $m $p not sent: scratch dir $TMPD is missing and cannot be recreated"
    return 1
  fi
  rm -f "$TMPD/last_err"
  printf '000' > "$TMPD/last_code"
  tok=$(api_token) || { warn "API $m $p not sent: no API token"; return 1; }
  out=$(mktemp "$TMPD/resp.XXXXXX") || { warn "API $m $p not sent: cannot create a response file in $TMPD"; return 1; }
  local args=(-sS -o "$out" -w '%{http_code}' -K - -X "$m"
              -H 'Content-Type: application/json' -H 'x-keyfactor-requested-with: APIClient')
  [ -n "${E2E_CA_CERT:-}" ] && args+=(--cacert "$E2E_CA_CERT")
  [ -n "$b" ] && args+=(--data "@$b")
  # one extra request header, e.g. API_HEADER='x-certificateformat: PEM' api POST /Certificates/Download ...
  [ -n "${API_HEADER:-}" ] && args+=(-H "$API_HEADER")
  # The token goes to curl through stdin (-K -), never through argv.
  code=$(printf 'header = "Authorization: Bearer %s"\n' "$tok" | curl "${args[@]}" "$url") || code=000
  tok=""
  case $code in [0-9][0-9][0-9]) : ;; *) code=000 ;; esac
  printf '%s' "$code" > "$TMPD/last_code"
  case $code in
    2??) cat "$out"; rm -f "$out"; return 0 ;;
    *)   head -c 4000 "$out" > "$TMPD/last_err" 2>/dev/null
         warn "API $m $p -> HTTP $code: $(head -c 300 "$out" | tr '\n' ' ')"; rm -f "$out"; return 1 ;;
  esac
}
api_code() { cat "$TMPD/last_code" 2>/dev/null || printf '000'; }

# api_reason : short human text for the last failed request (Command's FailedOperations reasons,
# else its Message). Error bodies do not echo the request, so no secrets can appear here.
api_reason() {
  local r
  r=$(jq -r '
        if ((.FailedOperations // []) | length) > 0 then ([.FailedOperations[] | .Reason // empty] | join("; "))
        elif (.Message // "") != "" then .Message
        else empty end' "$TMPD/last_err" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//' | cut -c1-300)
  [ -n "$r" ] || r=$(head -c 200 "$TMPD/last_err" 2>/dev/null | tr '\n' ' ')
  printf '%s' "${r:-no response body}"
}

# -------------------------------------------------------- scheduling guard ---
# Every helper that asks Command to schedule a job (Add, Remove, Schedule, DiscoveryJob, ...)
# reports the outcome here. A rejected request is a FAIL right away (with Command's reason),
# the job is NOT registered (nothing to wait for), and E2E_MAX_REJECTS consecutive rejections
# abort the phase instead of hammering the lab.
SCHED_STREAK=0
sched_ok() { SCHED_STREAK=0; }
# sched_fail LABEL WHAT : record the rejected request; call right after the failed api call
sched_fail() {
  local label=$1 what=$2 code reason
  code=$(api_code); reason=$(api_reason)
  SCHED_STREAK=$((SCHED_STREAK + 1))
  # a synthetic job result, so that dependent verdicts fail with the reason instead of waiting
  jq -n --arg m "scheduling rejected by Command (HTTP $code): $reason" '{Result:"Rejected",Status:"Rejected",Message:$m}' \
    > "$WORK/jobs/$label.json" 2>/dev/null || true
  N_FAIL=$((N_FAIL + 1))
  _emit FAIL "$label" "$what: request rejected, no job scheduled" "Command accepts the request and schedules a job" "HTTP $code: $reason" ""
  if [ "$SCHED_STREAK" -ge "${E2E_MAX_REJECTS:-3}" ]; then
    say "== ABORTING phase $PHASE: Command rejected $SCHED_STREAK scheduling requests in a row (last: HTTP $code: $reason)."
    say "==   No more requests are sent. Fix the cause first; run cleanup.sh for anything already created."
    finish
  fi
}

# sched_refused LABEL WHAT : like sched_fail, for a request whose EXPECTED outcome is a refusal
# ("expect rejection" mode). Command and the extension both validate (Command at scheduling,
# the extension in the job), so a refusal case passes when either layer says no. A 4xx answer
# is recorded as the job result "Refused" with Command's reason, is NOT a FAIL and does not
# touch the abort streak (neither counts it nor resets it); the case's own verdict (refused_ok)
# decides. Anything else (no answer, HTTP 5xx) is no refusal: it is an ordinary sched_fail.
sched_refused() {
  local label=$1 what=$2 code reason
  code=$(api_code)
  case $code in
    4??) : ;;
    *) sched_fail "$label" "$what"; return 0 ;;
  esac
  reason=$(api_reason)
  jq -n --arg m "refused by Command at scheduling (HTTP $code): $reason" '{Result:"Refused",Status:"Refused",Message:$m}' \
    > "$WORK/jobs/$label.json" 2>/dev/null || true
}

# refused_ok LABEL PATTERN : did the request get refused, at either layer? True when Command
# refused it at scheduling, or the job ran and failed with a message matching PATTERN (egrep, any
# case). A job that succeeded, or failed for another reason, is not an accepted refusal; the
# caller must also check that the existing data is unchanged.
refused_ok() {
  case $(job_result "$1") in
    Refused) return 0 ;;
    Failure) job_message "$1" | grep -Ei "$2" >/dev/null ;;
    *) return 1 ;;
  esac
}
# refusal_layer LABEL : where the refusal happened, for the report
refusal_layer() {
  case $(job_result "$1") in
    Refused) printf 'command-scheduling' ;;
    Failure) printf 'extension-job' ;;
    *) printf 'none' ;;
  esac
}

# --------------------------------------------------------- lab discovery ----
# resolve_lab : agent id of the UO and store type ids / capabilities, cached in state
resolve_lab() {
  local t j aid
  if dry; then dsay "resolve UO agent '${E2E_UO_AGENT:-?}' and store type ids from Command (read-only GETs)"; return 0; fi
  api GET "/Agents?PageReturned=1&ReturnLimit=1" >/dev/null || die "Command API not reachable, or the token was rejected (check E2E_COMMAND_URL, E2E_TOKEN_CMD, E2E_CA_CERT)"
  aid=$(api GET "/Agents?PageReturned=1&ReturnLimit=500" | jq -r --arg n "$E2E_UO_AGENT" '[.[]? | select(.ClientMachine == $n) | .AgentId] | first // empty')
  [ -n "$aid" ] || die "no orchestrator named '$E2E_UO_AGENT' found in Command (set E2E_UO_AGENT to its name in Command)"
  state_set agent.id "$aid"
  for t in K8SCert K8SCluster K8SJKS K8SNS K8SPKCS12 K8SSecret K8STLSSecr; do
    j=$(api GET "/CertificateStoreTypes/Name/$t" | jq -c 'if type == "array" then .[0] else . end // empty')
    [ -n "$j" ] || die "store type '$t' is not defined in Command"
    state_set "st.$t" "$(printf '%s' "$j" | jq -r '.StoreType')"
    state_set "st.$t.discovery" "$(printf '%s' "$j" | jq -r '.SupportedOperations.Discovery // false')"
  done
}
st_id() { state_get "st.$1"; }

# ------------------------------------------------------------- job history --
# NB: the Keyfactor API's SortAscending is inverted: 0 = ascending, 1 = descending.
hist_recent() { api GET "/OrchestratorJobs/JobHistory?PageReturned=1&ReturnLimit=${E2E_HIST_LIMIT:-500}&SortField=OperationStart&SortAscending=1"; }
# hist_max_id : highest job history id; non-zero when the history cannot be read (a base of 0
# would make every old job look like a result of this batch)
hist_max_id() {
  local j
  j=$(hist_recent) || return 1
  printf '%s' "$j" | jq -e 'if type == "array" then (map(.JobHistoryId) | max // 0) else error("not an array") end' 2>/dev/null
}

BATCH_BASE=0
batch_begin() {
  if dry; then BATCH_BASE=0; return 0; fi
  BATCH_BASE=$(hist_max_id) || die "cannot read the Command job history (API error, see above)"
  rm -f "$WORK/jobs/pending"
}

# job_register LABEL CM PATH_SUFFIX TYPE_REGEX [BASE] [SCHEDULE_TIME] : remember a job to wait for.
# SCHEDULE_TIME is the ExactlyOnce time the job was scheduled with (discovery jobs, see disc_submit);
# it identifies the job when Command's history entry carries no ClientMachine.
job_register() {
  local base=${5:-$BATCH_BASE} sched=${6:-}
  dry && return 0
  # '|' separated (a tab would collapse an empty path-suffix field when read back)
  printf '%s|%s|%s|%s|%s|%s\n' "$1" "$base" "$2" "$3" "$4" "$sched" >> "$WORK/jobs/pending"
  rm -f "$WORK/jobs/$1.json"
}

# Command re-queues a job whose result was a failure (status CompletedWillRetry) about every
# 5 minutes, and every retry is a NEW history entry with a higher JobHistoryId but the SAME
# JobId. Each job the suite has already waited for is therefore remembered by JobId, and its
# later retries are never taken for the result of a newer job on the same store.
# Command 26.x returns ClientMachine (and StorePath) null in the history entry of a DISCOVERY job,
# so such an entry is matched instead by this UO's agent name, the job type and the ExactlyOnce
# schedule time the suite sent (SCHED, unique per discovery job of a run; see disc_submit).
# Returns 0 found, 1 timeout, 2 when the job history could not be read for ~1 minute in a row.
_wait_one() { # BASE CM PSUF TRE OUT [SCHED]
  local base=$1 cm=$2 psuf=$3 tre=$4 out=$5 sched=${6:-} deadline entry seen hist hfail=0
  deadline=$(( $(date +%s) + E2E_JOB_TIMEOUT ))
  while :; do
    seen=$(cat "$WORK/state/jobids.seen" 2>/dev/null || true)
    if hist=$(hist_recent); then hfail=0; else hfail=$((hfail + 1)); hist=""; fi
    [ "$hfail" -ge 12 ] && return 2
    entry=$(printf '%s' "$hist" | jq -c --argjson b "$base" --arg cm "$cm" --arg ps "$psuf" --arg tre "$tre" --arg seen "$seen" \
                                       --arg sched "$sched" --arg agent "${E2E_UO_AGENT:-}" '
      ($seen | split("\n")) as $S
      | [ .[]? | select(.JobHistoryId > $b
                      and (.ClientMachine == $cm
                           or (.ClientMachine == null and $sched != "" and $agent != ""
                               and .AgentMachine == $agent
                               and ((.Schedule.ExactlyOnce.Time // "") | sub("\\.[0-9]+Z$"; "Z")) == $sched))
                      and (.JobType | test($tre))
                      and ($ps == "" or ((.StorePath // "") | endswith($ps)))
                      and ((.Status // "") | test("^Completed"))
                      and ((.JobId // "") as $j | $j == "" or ($S | index($j)) == null)) ]
      | sort_by(.JobHistoryId) | last // empty' 2>/dev/null)
    if [ -n "$entry" ]; then
      printf '%s' "$entry" > "$out"
      printf '%s' "$entry" | jq -r '.JobId // empty' >> "$WORK/state/jobids.seen"
      return 0
    fi
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep "$E2E_JOB_POLL"
  done
}

# job_unschedule JOBID : stop Command from re-running a failed job. A job that failed is retried
# about every 5 minutes, and a retry re-applies the same request to whatever the store holds by
# then (the first real run: a refused Add was retried after a later Remove had deleted the
# secret, and recreated it). The suite has already recorded the failure it waited for, so the
# retries have no value and can only disturb later cases. Best effort: a failure here is a
# warning. E2E_NO_UNSCHEDULE=true keeps Command's retries.
job_unschedule() {
  local jid=$1 body
  dry && return 0
  [ "${E2E_NO_UNSCHEDULE:-false}" = true ] && return 0
  [ -n "$jid" ] || return 0
  body=$(mktemp "$TMPD/unsch.XXXXXX") || return 0
  jq -n --arg j "$jid" '{JobIds:[$j]}' > "$body"
  api POST /OrchestratorJobs/Unschedule "$body" >/dev/null || warn "could not unschedule the retries of failed job $jid: $(api_reason)"
  rm -f "$body"
  return 0
}

# batch_wait : wait for every registered job; results in $WORK/jobs/LABEL.json
# (a job that failed and will be retried by Command is unscheduled, see job_unschedule)
batch_wait() {
  local label base cm psuf tre sched rc
  dry && return 0
  [ -f "$WORK/jobs/pending" ] || return 0
  while IFS='|' read -r -u 3 label base cm psuf tre sched; do
    _wait_one "$base" "$cm" "$psuf" "$tre" "$WORK/jobs/$label.json" "$sched"; rc=$?
    case $rc in
      0) [ "$(job_status "$label")" = CompletedWillRetry ] && job_unschedule "$(jq -r '.JobId // empty' "$WORK/jobs/$label.json" 2>/dev/null)" ;;
      2) jq -n '{Result:"Error",Status:"Error",Message:"the Command job history could not be read (API errors for about a minute); not waiting any longer"}' > "$WORK/jobs/$label.json" ;;
      *) jq -n --arg m "timed out after ${E2E_JOB_TIMEOUT}s waiting for the job in Command job history" '{Result:"Timeout",Status:"Timeout",Message:$m}' > "$WORK/jobs/$label.json" ;;
    esac
  done 3< "$WORK/jobs/pending"
  rm -f "$WORK/jobs/pending"
}

job_result()  { jq -r '.Result // ""'  "$WORK/jobs/$1.json" 2>/dev/null; }
job_message() { jq -r '.Message // ""' "$WORK/jobs/$1.json" 2>/dev/null; }
job_status()  { jq -r '.Status // ""'  "$WORK/jobs/$1.json" 2>/dev/null; }
job_id()      { jq -r '.JobHistoryId // ""' "$WORK/jobs/$1.json" 2>/dev/null; }

# ---------------------------------------------------------------- stores ----
# stores_all : the JSON array of every certificate store. Non-zero (and no output) when the
# request failed or the answer is not a JSON array; an empty list is "[]" with status 0, so
# callers can tell "no stores" from "could not ask".
stores_all() {
  local j
  dry && return 0
  j=$(api GET "/CertificateStores?PageReturned=1&ReturnLimit=3000") || return 1
  printf '%s' "$j" | jq -e 'type == "array"' >/dev/null 2>&1 || { warn "unexpected answer while listing certificate stores (not a JSON array)"; return 1; }
  printf '%s' "$j"
}

# store_find CM PATH : id of the store with exactly this client machine + path
store_find() {
  stores_all | jq -r --arg cm "$1" --arg p "$2" '[.[]? | select(.ClientMachine == $cm and .Storepath == $p) | .Id] | first // empty'
}
# store_find_suffix CM SUFFIX : id of the (discovered) store whose path ends with /SUFFIX or equals it
store_find_suffix() {
  stores_all | jq -r --arg cm "$1" --arg s "$2" '[.[]? | select(.ClientMachine == $cm and ((.Storepath == $s) or ((.Storepath // "") | endswith("/" + $s)))) | .Id] | first // empty'
}
store_field() { # ID FIELD
  api GET "/CertificateStores/$1" | jq -r --arg f "$2" '.[$f] // empty'
}
# own_store_ids : ids of every store this run owns (client machine = PREFIX or PREFIX-*).
# FAILS (non-zero) when Command cannot be asked; an empty result with status 0 means "none".
own_store_ids() {
  local j
  j=$(stores_all) || return 1
  printf '%s' "$j" | jq -r --arg p "$PREFIX" '.[]? | select(.ClientMachine == $p or (.ClientMachine | startswith($p + "-"))) | .Id'
}
# own_cert_ids : ids of the Command certificates issued by this run's test CAs. Same contract
# as own_store_ids: non-zero when Command cannot be asked.
own_cert_ids() {
  local q j ids1 ids2
  q=$(printf 'IssuerDN -contains "%s"' "$PREFIX" | jq -sRr @uri)
  j=$(api GET "/Certificates?QueryString=$q&PageReturned=1&ReturnLimit=500") || return 1
  printf '%s' "$j" | jq -e 'type == "array"' >/dev/null 2>&1 || { warn "unexpected answer while listing certificates (not a JSON array)"; return 1; }
  ids1=$(printf '%s' "$j" | jq -r --arg p "$PREFIX" '.[]? | select((.IssuerDN // "") | test("CN=" + $p + " (Root|Intermediate) CA")) | .Id')
  # the certificate of the fixtures' approved CSR is issued by the cluster's own client CA (K8SCert inventory
  # records it in Command), so it is found by its exact subject instead
  q=$(printf 'IssuedDN -contains "CN=%s-csr-user,O=%s"' "$PREFIX" "$PREFIX" | jq -sRr @uri)
  j=$(api GET "/Certificates?QueryString=$q&PageReturned=1&ReturnLimit=500") || return 1
  printf '%s' "$j" | jq -e 'type == "array"' >/dev/null 2>&1 || { warn "unexpected answer while listing certificates (not a JSON array)"; return 1; }
  ids2=$(printf '%s' "$j" | jq -r --arg s "CN=$PREFIX-csr-user,O=$PREFIX" '.[]? | select((.IssuedDN // "") == $s) | .Id')
  printf '%s\n%s\n' "$ids1" "$ids2" | sed '/^$/d' | sort -un
}
# delete_stores IDS... : delete by id. Refuses ids that are not owned by this prefix.
# Returns non-zero when Command did not accept the delete.
delete_stores() {
  local own id body keep rc
  [ $# -gt 0 ] || return 0
  if dry; then dsay "DELETE /CertificateStores ($# store(s) owned by prefix $PREFIX)"; return 0; fi
  own=$(own_store_ids) || return 1
  keep=""
  for id in "$@"; do
    if printf '%s\n' "$own" | grep -x "$id" >/dev/null; then keep="$keep $id"; else warn "refusing to delete store $id: not owned by prefix $PREFIX"; fi
  done
  [ -n "$keep" ] || return 0
  body=$(mktemp "$TMPD/del.XXXXXX") || return 1
  # shellcheck disable=SC2086
  printf '%s\n' $keep | jq -R . | jq -s . > "$body"
  api DELETE /CertificateStores "$body" >/dev/null; rc=$?
  rm -f "$body"
  return $rc
}
# purge_cm CM : remove leftover stores of one of our client machines (idempotent reruns).
# Non-zero when Command cannot be asked or refuses the delete.
purge_cm() {
  local cm=$1 ids j
  case $cm in "$PREFIX"|"$PREFIX"-*) : ;; *) die "purge_cm: '$cm' is outside prefix $PREFIX" ;; esac
  dry && { dsay "remove leftover Command stores for client machine $cm (if any)"; return 0; }
  j=$(stores_all) || return 1
  ids=$(printf '%s' "$j" | jq -r --arg cm "$cm" '.[]? | select(.ClientMachine == $cm) | .Id') || return 1
  [ -n "$ids" ] || return 0
  # shellcheck disable=SC2086
  delete_stores $ids
}

# norm_path PATH : drop the leading cluster/host segment of a discovered path
norm_path() { sed 's#^[^/]*/##'; }

# discovered_paths CM : normalised paths of the stores discovery produced for CM
discovered_paths() {
  stores_all | jq -r --arg cm "$1" '.[]? | select(.ClientMachine == $cm) | .Storepath' | norm_path | sort
}

# schedule_inventory IDS... : immediate inventory
schedule_inventory() {
  local body ids rc
  [ $# -gt 0 ] || return 0
  dry && { dsay "POST /CertificateStores/Schedule (immediate inventory for $# store(s))"; return 0; }
  body=$(mktemp "$TMPD/sch.XXXXXX") || return 1
  ids=$(printf '%s\n' "$@" | jq -R . | jq -s -c .)
  jq -n --argjson ids "$ids" '{StoreIds:$ids,Schedule:{Immediate:true}}' > "$body"
  api POST /CertificateStores/Schedule "$body" >/dev/null; rc=$?
  rm -f "$body"
  return $rc
}

# store_props EXTRA_JSON : the store Properties string. The UO authenticates with
# its in-cluster identity, so the server username is the literal "kubeconfig"
# and no server password is sent.
store_props() {
  jq -n -c --argjson e "$1" '{ServerUsername:"kubeconfig",ServerUseSsl:"false"} + $e'
}

# mk_store CM PATH TYPE PROPS_JSON USE_PW(yes|"") CREATE_IF_MISSING(true|false)
#   creates (or reuses) an approved store served by the UO. USE_PW=yes sends the
#   run's keystore password as the store password (read from a file, never argv).
#   Echoes the store id.
mk_store() {
  local cm=$1 path=$2 type=$3 extra=$4 usepw=${5:-} cim=${6:-false} id body props agent
  if dry; then dsay "create store type=$type cm=$cm path=$path props=$extra createIfMissing=$cim"; return 0; fi
  id=$(store_find "$cm" "$path") || return 1   # cannot tell whether it exists: do not create a duplicate
  if [ -n "$id" ]; then printf '%s' "$id"; return 0; fi
  agent=$(state_get agent.id)
  body=$(mktemp "$TMPD/mk.XXXXXX") || return 1
  props=$(store_props "$extra")
  jq -n --arg cm "$cm" --arg sp "$path" --argjson t "$(st_id "$type")" --arg props "$props" \
        --arg agent "$agent" --argjson cim "$cim" --arg usepw "$usepw" --rawfile pw "$KSPW_FILE" \
        '{ClientMachine:$cm,Storepath:$sp,CertStoreType:$t,CreateIfMissing:$cim,Properties:$props,AgentId:$agent,AgentAssigned:true}
         + (if $cim then {} else {InventorySchedule:{Immediate:true}} end)
         + (if $usepw == "" then {} else {Password:{SecretValue:$pw}} end)' > "$body"
  id=$(api POST /CertificateStores "$body" | jq -r '.Id // empty')
  rm -f "$body"
  [ -n "$id" ] || return 1
  printf '%s' "$id"
}

# store_inventory ID : inventory rows as JSON array
store_inventory() { api GET "/CertificateStores/$1/Inventory?PageReturned=1&ReturnLimit=500"; }

# inv_check ID DESC STOREID "ROW|ROW..." [MODE] [ALIAS_REGEX] [ISSUE]
#   rows are "alias|key|certs" one per line (as separate args joined by newline)
#   alias  : exact alias or * (any)
#   key    : yes | no | *
#   certs  : comma list of cert names (exact set), ~a,b (contains all), or *
#   MODE   : exact (default) | extra-no (extra rows allowed if they have no private key)
#            | subset (extra rows allowed)
#   ALIAS_REGEX : only consider actual rows whose alias matches (used for K8SCluster)
inv_check() {
  local id=$1 desc=$2 sid=$3 exp=$4 mode=${5:-exact} are=${6:-} issue=${7:-} inv res
  want "$id" || return 0
  if dry; then verdict "$id" 1 "$desc" "$(printf '%s' "$exp" | csv)" "" "$issue"; return 0; fi
  inv=$(store_inventory "$sid") || { verdict "$id" 0 "$desc" "$(printf '%s' "$exp" | csv)" "could not read inventory (store $sid)" "$issue"; return 0; }
  res=$(printf '%s' "$inv" | jq -r --rawfile exp <(printf '%s\n' "$exp") --slurpfile m "$WORK/pki/thumbs.json" \
        --arg mode "$mode" --arg are "$are" '
    def pk: ((.Parameters.PrivateKeyEntry // "") | tostring | ascii_downcase) as $p
            | if ($p == "yes" or $p == "true") then "yes" elif ($p == "no" or $p == "false") then "no" else $p end;
    def ok($e; $a):
      ($e.a == "*" or $e.a == $a.a) and ($e.p == "*" or $e.p == $a.p)
      and (if $e.c == "*" then true
           elif ($e.c | startswith("~")) then ($e.c[1:] | split(",") | all(. as $x | any($a.c[]; . == $x)))
           else (($e.c | split(",") | sort) == $a.c) end);
    ($exp | split("\n") | map(select(length > 0) | split("|") | {a: .[0], p: .[1], c: .[2]})) as $E
    | ([ .[]? | {a: .Name, p: pk,
                 c: ([.Certificates[]? | ((.Thumbprint | ascii_downcase) as $t | ($m[0][$t] // $t))] | sort)}
         | select($are == "" or (.a | test($are))) ]) as $A
    | ( [ $E[] | . as $e | select(([ $A[] | select(ok($e; .)) ] | length) == 0) | "missing \(.a)|\(.p)|\(.c)" ]
      + ( if $mode == "subset" then []
          else [ $A[] | . as $a
                 | select(([ $E[] | select(ok(.; $a)) ] | length) == 0)
                 | select($mode == "exact" or $a.p != "no")
                 | "unexpected \($a.a)|\($a.p)|\($a.c | join(","))" ] end ) ) as $problems
    | if ($problems | length) == 0 then "OK" else ($problems | join("; ")) end')
  if [ "$res" = OK ]; then
    verdict "$id" 1 "$desc" "$(printf '%s' "$exp" | csv)" "inventory matches" "$issue"
  else
    verdict "$id" 0 "$desc" "$(printf '%s' "$exp" | csv)" "$res" "$issue"
  fi
}

# --------------------------------------------------------- pki / keystores ---
thumb_name() { # THUMB -> name or thumb
  local n
  n=$(jq -r --arg t "$1" '.[$t] // empty' "$WORK/pki/thumbs.json" 2>/dev/null)
  printf '%s' "${n:-$1}"
}

cert_thumb() { openssl x509 -in "$1" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'; }

# pem_names FILE : names of the certificates in a PEM file, in file order, one per line
pem_names() {
  local f=$1 n i d
  dry && return 0
  [ -s "$f" ] || return 0
  n=$(grep -c 'BEGIN CERTIFICATE' "$f" || true)
  [ "${n:-0}" -gt 0 ] || return 0
  d=$(mktemp -d "$TMPD/pem.XXXXXX")
  awk -v d="$d" '/-----BEGIN CERTIFICATE-----/ {k++} k > 0 {print > (d "/c" k ".pem")}' "$f"
  i=1
  while [ "$i" -le "$n" ]; do
    thumb_name "$(cert_thumb "$d/c$i.pem")"; printf '\n'
    i=$((i + 1))
  done
  rm -rf "$d"
}

# sec_json NS NAME
sec_json() { kube_get -n "$1" get secret "$2" -o json 2>/dev/null; }
sec_exists() { sec_json "$1" "$2" | jq -e '.metadata.name' >/dev/null 2>&1; }
sec_type()   { sec_json "$1" "$2" | jq -r '.type // empty'; }
sec_keys()   { sec_json "$1" "$2" | jq -r '(.data // {}) | keys[]' | sort; }
# sec_field NS NAME FIELD OUTFILE : decoded data field into OUTFILE (empty file if absent)
sec_field() {
  : > "$4"
  sec_json "$1" "$2" | jq -r --arg f "$3" '.data[$f] // empty' | base64 --decode > "$4" 2>/dev/null || true
}
# sec_chain NS NAME FIELD : ordered names of the certs in a PEM field, comma separated
sec_chain() {
  local f; f=$(mktemp "$TMPD/fld.XXXXXX")
  sec_field "$1" "$2" "$3" "$f"
  pem_names "$f" | csv
  rm -f "$f"
}
# sec_has_key NS NAME FIELD : yes | no (non-empty private key material present)
sec_has_key() {
  local f r; f=$(mktemp "$TMPD/fld.XXXXXX")
  sec_field "$1" "$2" "$3" "$f"
  if grep -q 'PRIVATE KEY' "$f" 2>/dev/null; then r=yes; else r=no; fi
  rm -f "$f"; printf '%s' "$r"
}
# sec_field_size NS NAME FIELD : bytes (0 when absent or empty)
sec_field_size() {
  local f s; f=$(mktemp "$TMPD/fld.XXXXXX")
  sec_field "$1" "$2" "$3" "$f"
  s=$(wc -c < "$f" | tr -d ' ')
  rm -f "$f"; printf '%s' "$s"
}

# ks_fetch NS NAME FIELD OUTFILE
ks_fetch() { sec_field "$1" "$2" "$3" "$4"; }
# ks_aliases FILE TYPE : "alias:entrytype" lines (JKS | PKCS12)
ks_aliases() {
  dry && return 0
  [ -s "$1" ] || return 0
  keytool -list -keystore "$1" -storetype "$2" -storepass:file "$KSPW_FILE" 2>/dev/null \
    | sed -nE 's/^([^,]+), .*, (PrivateKeyEntry|trustedCertEntry),?.*$/\1:\2/p' | sort
}
ks_alias_thumb() { # FILE TYPE ALIAS -> leaf cert name
  local t
  dry && return 0
  t=$(keytool -list -v -keystore "$1" -storetype "$2" -storepass:file "$KSPW_FILE" -alias "$3" 2>/dev/null \
      | sed -nE 's/^[[:space:]]*SHA1: *//p' | head -1 | tr -d ':' | tr 'A-F' 'a-f')
  [ -n "$t" ] && thumb_name "$t"
}
ks_alias_chainlen() { # FILE TYPE ALIAS
  dry && return 0
  keytool -list -v -keystore "$1" -storetype "$2" -storepass:file "$KSPW_FILE" -alias "$3" 2>/dev/null \
    | sed -nE 's/^Certificate chain length: ([0-9]+).*/\1/p' | head -1
}
# ks_count FILE TYPE : number of entries
ks_count() { ks_aliases "$1" "$2" | sed '/^$/d' | wc -l | tr -d ' '; }

# gen_pki : throwaway test PKI in $WORK/pki (idempotent). Names embed the prefix.
gen_pki() {
  local d=$WORK/pki n alg
  if dry; then dsay "generate throwaway test PKI (root, intermediate, leaf1-6 (leaf2 = EC P-256), JKS + PKCS12 keystores) in a temp dir"; return 0; fi
  if [ -s "$d/thumbs.json" ] && [ -s "$d/store.jks" ] && [ -s "$KSPW_FILE" ]; then
    say "PKI already present in $d (reusing)"; return 0
  fi
  command -v openssl >/dev/null || die "openssl is required"
  command -v keytool >/dev/null || die "keytool (a JDK) is required to build the JKS/PKCS12 fixtures"
  ( umask 077
    rm -rf "$d"; mkdir -p "$d"
    openssl rand -hex 16 | tr -d '\n' > "$KSPW_FILE" )
  (
    set -e
    cd "$d"
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.crt -days 30 \
      -subj "/CN=$PREFIX Root CA" -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/CN=$PREFIX Intermediate CA" 2>/dev/null
    printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > int.ext
    openssl x509 -req -in int.csr -CA root.crt -CAkey root.key -CAcreateserial -out int.crt -days 30 -extfile int.ext 2>/dev/null
    for n in leaf1 leaf2 leaf3 leaf4 leaf5 leaf6; do
      alg=rsa; [ "$n" = leaf2 ] && alg=ec
      if [ "$alg" = ec ]; then
        openssl ecparam -name prime256v1 -genkey -noout -out "$n.ec.key" 2>/dev/null
        openssl pkcs8 -topk8 -nocrypt -in "$n.ec.key" -out "$n.key"
      else
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$n.key" 2>/dev/null
      fi
      openssl req -new -key "$n.key" -out "$n.csr" -subj "/CN=$n.$PREFIX.example.test" 2>/dev/null
      printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:%s.%s.example.test\n' "$n" "$PREFIX" > "$n.ext"
      openssl x509 -req -in "$n.csr" -CA int.crt -CAkey int.key -CAcreateserial -out "$n.crt" -days 30 -extfile "$n.ext" 2>/dev/null
      cat "$n.crt" int.crt > "$n.chain2.pem"
    done
    cat int.crt root.crt > introot.crt
    # keystores: leaf1 key entry (+ chain) and the root as a trusted-cert entry
    openssl pkcs12 -export -inkey leaf1.key -in leaf1.crt -certfile int.crt -name leaf1 \
      -out p12tmp.p12 -passout "file:$KSPW_FILE" 2>/dev/null
    cp p12tmp.p12 store.p12
    keytool -importcert -noprompt -storetype PKCS12 -keystore store.p12 -storepass:file "$KSPW_FILE" \
      -alias trustedroot -file root.crt >/dev/null 2>&1
    rm -f store.jks
    keytool -importkeystore -srckeystore p12tmp.p12 -srcstoretype PKCS12 -srcstorepass:file "$KSPW_FILE" \
      -destkeystore store.jks -deststoretype JKS -deststorepass:file "$KSPW_FILE" -destkeypass:file "$KSPW_FILE" \
      -srcalias leaf1 -destalias leaf1 -noprompt >/dev/null 2>&1
    keytool -importcert -noprompt -storetype JKS -keystore store.jks -storepass:file "$KSPW_FILE" \
      -alias trustedroot -file root.crt >/dev/null 2>&1
    cp store.jks store2.jks; cp store.p12 store2.p12
    # PFX bundles for the Command import (with chain incl. root so Command can sort it)
    for n in leaf2 leaf3 leaf4; do
      openssl pkcs12 -export -inkey "$n.key" -in "$n.crt" -certfile introot.crt -name "$n" \
        -out "$n.pfx" -passout "file:$KSPW_FILE" 2>/dev/null
    done
    openssl x509 -in leaf6.crt -outform DER -out leaf6.der
    # The CA keys are not needed once the leaves are signed. On Command 26+ the root goes into a trust
    # bundle (see chain_setup), so its private key must not outlive the PKI's generation.
    rm -f root.key int.key
  ) || die "PKI generation failed"
  ( cd "$d" || exit 1
    for n in leaf1 leaf2 leaf3 leaf4 leaf5 leaf6 int root; do
      f=$n.crt; [ "$n" = int ] && f=int.crt; [ "$n" = root ] && f=root.crt
      printf '%s\t%s\n' "$(cert_thumb "$f")" "$n"
    done > thumbs.tsv )
  jq -R -s 'split("\n") | map(select(length > 0) | split("\t") | {(.[0]): .[1]}) | add' "$d/thumbs.tsv" > "$d/thumbs.json"
  say "generated test PKI (leaf1-6, intermediate, root) and keystores"
}

# name_thumb NAME : the lower-case sha1 thumbprint of a generated cert
name_thumb() { jq -r --arg n "$1" 'to_entries[] | select(.value == $n) | .key' "$WORK/pki/thumbs.json"; }

# ------------------------------------------------------- command certificates
# cert_lookup NAME : Command certificate id for a generated cert, found by thumbprint
cert_lookup() {
  local th; th=$(upper "$(name_thumb "$1")")
  api GET "/Certificates?QueryString=$(printf 'Thumbprint -eq "%s"' "$th" | jq -sRr @uri)&PageReturned=1&ReturnLimit=5" \
    | jq -r '[.[]? | .Id] | first // empty'
}

# cert_has_key ID : yes | no. Only the single-certificate GET reports the flag reliably; the
# list endpoint says false for certificates that do have a key.
cert_has_key() {
  local r
  r=$(api GET "/Certificates/$1?includeHasPrivateKey=true" | jq -r 'if .HasPrivateKey == true then "yes" else "no" end') || return 1
  printf '%s' "$r"
}

# cert_import NAME [pfx|der] : import into Command once; stores state cid.NAME
#
# A PFX import must end with a record that HAS a private key, or every later Add with
# IncludePrivateKey=true is refused ("No private key could be found for the given
# certificate"). Command's Import never adds a key to a record that already exists (it
# answers HTTP 200 with ImportStatus ExistsMissingOwnerRole and leaves the record as it
# was), and the inventory of a store that holds the certificate creates exactly such a
# keyless record. So an existing record is only reused when it has a key; a keyless record
# of one of OUR test certificates (issuer = this run's test CA) is deleted and the PFX is
# imported again.
cert_import() {
  local n=$1 kind=${2:-pfx} body id res status haskey
  if dry; then dsay "import test certificate $n ($kind) into Command"; return 0; fi
  id=$(cert_lookup "$n") || return 1
  if [ -n "$id" ] && [ "$kind" = pfx ]; then
    haskey=$(cert_has_key "$id") || { warn "cannot read certificate $n (Command id $id)"; return 1; }   # never act on a failed read
  else
    haskey=yes
  fi
  if [ "$haskey" != yes ]; then
    # never delete anything that is not issued by this run's own test CA
    if ! api GET "/Certificates/$id" | jq -e --arg p "CN=$PREFIX Intermediate CA" '(.IssuerDN // "") | contains($p)' >/dev/null; then
      warn "certificate $n (Command id $id) exists without a private key and is not issued by this run's test CA; not touching it"
      return 1
    fi
    say "certificate $n exists in Command without a private key (created by an inventory?); replacing it with the PFX import"
    body=$(mktemp "$TMPD/delc.XXXXXX") || return 1
    printf '[%s]' "$id" > "$body"
    api DELETE /Certificates "$body" >/dev/null || { rm -f "$body"; warn "could not delete the keyless record of $n (Command id $id)"; return 1; }
    rm -f "$body"
    id=""
  fi
  if [ -z "$id" ]; then
    body=$(mktemp "$TMPD/imp.XXXXXX") || return 1
    if [ "$kind" = pfx ]; then
      jq -n --rawfile c <(base64 < "$WORK/pki/$n.pfx" | tr -d '\n') --rawfile p "$KSPW_FILE" '{Certificate:$c,Password:$p}' > "$body"
    else
      jq -n --rawfile c <(base64 < "$WORK/pki/$n.der" | tr -d '\n') '{Certificate:$c}' > "$body"
    fi
    res=$(api POST /Certificates/Import "$body") || { rm -f "$body"; return 1; }
    rm -f "$body"
    status=$(printf '%s' "$res" | jq -r '.ImportStatus // ""' 2>/dev/null)
    id=$(cert_lookup "$n") || return 1
  fi
  [ -n "$id" ] || return 1
  if [ "$kind" = pfx ] && [ "$(cert_has_key "$id" 2>/dev/null)" != yes ]; then
    warn "certificate $n (Command id $id) has no private key after the PFX import${status:+ (ImportStatus $status)}; Add with a key cannot work"
    return 1
  fi
  state_set "cid.$n" "$id"
}

cid() { state_get "cid.$1"; }

# ------------------------------------------------- command version / chain ---
# command_version : Command's version (e.g. 26.2.2.126), cached in the run state. Non-zero when
# it cannot be read. /Status/ApplicationInfo first; /License (KeyfactorVersion) as the fallback.
command_version() {
  local v
  v=$(state_get command.version)
  if [ -z "$v" ]; then
    dry && { printf 'unknown'; return 0; }
    v=$(api GET /Status/ApplicationInfo 2>/dev/null | jq -r '.Version // empty' 2>/dev/null)
    [ -n "$v" ] || v=$(api GET /License 2>/dev/null | jq -r '.KeyfactorVersion // empty' 2>/dev/null)
    [ -n "$v" ] || return 1
    state_set command.version "$v"
  fi
  printf '%s' "$v"
}
# command_major : the major version number (26 for 26.2.2.126); non-zero when unknown
command_major() {
  local v m
  v=$(command_version) || return 1
  m=${v%%.*}
  case $m in ''|*[!0-9]*) return 1 ;; esac
  printf '%s' "$m"
}

# ------------------------------------------------------------ store types ---
# The store types this extension defines, from the repository's integration-manifest.json. A lab whose store
# types were created from another source can lack properties: both kfclab labs had K8SJKS/K8SPKCS12 without
# PasswordIsK8SSecret, PasswordFieldName and StorePasswordPath, so Command refused every store that set them and
# the password modes had never run through Command.
E2E_MANIFEST=${E2E_MANIFEST:-$E2E_DIR/../../integration-manifest.json}

# command_store_types : Command's store types (JSON array), cached for the process. Non-zero when unreadable.
_ST_CACHE=""
command_store_types() {
  if [ -z "$_ST_CACHE" ]; then
    _ST_CACHE=$(api GET /CertificateStoreTypes) || { _ST_CACHE=""; return 1; }
    printf '%s' "$_ST_CACHE" | jq -e 'type == "array"' >/dev/null 2>&1 || { _ST_CACHE=""; return 1; }
  fi
  printf '%s' "$_ST_CACHE"
}

# store_type_missing_props SHORTNAME PROP... : the PROPs Command's store type does not define, one per line
# (all of them when the store type itself is missing). Non-zero when Command cannot be asked.
store_type_missing_props() {
  local st=$1 j; shift
  j=$(command_store_types) || return 1
  printf '%s' "$j" | jq -r --arg s "$st" --args '
    ([.[] | select(.ShortName == $s) | .Properties[]?.Name]) as $have
    | $ARGS.positional[] | select(. as $p | $have | index($p) | not) | "\($s).\(.)"' "$@"
}

# store_types_check : every K8S store type of integration-manifest.json exists in Command with all of the
# manifest's properties (Command may define more, e.g. ServerUseSsl). Prints what is missing; non-zero when
# anything is missing or Command cannot be asked. E2E_STORE_TYPE_CHECK=warn makes a mismatch a warning.
store_types_check() {
  local missing="" st props
  if dry; then dsay "compare Command's K8S store types with $E2E_MANIFEST (every manifest property must exist)"; return 0; fi
  [ -s "$E2E_MANIFEST" ] || { warn "integration-manifest.json not found at $E2E_MANIFEST (set E2E_MANIFEST)"; return 1; }
  for st in $(jq -r '.about.orchestrator.store_types[].ShortName' "$E2E_MANIFEST"); do
    # shellcheck disable=SC2046
    props=$(store_type_missing_props "$st" $(jq -r --arg s "$st" '.about.orchestrator.store_types[] | select(.ShortName == $s) | .Properties[].Name' "$E2E_MANIFEST")) \
      || { warn "could not read the store types from Command: $(api_reason)"; return 1; }
    [ -n "$props" ] && missing="$missing $props"
  done
  if [ -n "$missing" ]; then
    warn "Command's store types lack properties defined in integration-manifest.json:$(printf ' %s' $missing)"
    warn "Cases that set them cannot run (Command refuses such stores). Update the store types; Command only allows that while no store uses them (see the README, 'Store types')"
    [ "${E2E_STORE_TYPE_CHECK:-on}" = warn ] && return 0
    return 1
  fi
  say "store types match integration-manifest.json"
}

# The suite's trust bundle. Command 26.x builds a certificate's chain (for a management Add with the
# chain, or a download with IncludeChain) only up to a TRUSTED root: a root in a trust bundle, or one
# reached through AIA URLs. Having the root and intermediate in the Command database is not enough
# (0xA0110001 "Chain could not be built"; the Add then carries the leaf only). The throwaway test PKI has
# no AIA, so its root goes into a trust bundle owned by the run. cleanup.sh removes it.
tb_name() { printf '%s-test-pki' "$PREFIX"; }

# trust_bundle_id : id of the run's trust bundle, empty when there is none. FAILS (non-zero) when
# Command cannot be asked, so "could not ask" is never read as "none". The one exception is HTTP 404:
# Command before 26.x has no trust bundles at all (no /TrustBundles endpoint), so nothing of ours can exist.
# The bundle is looked up by its exact name, not by reading one page of every bundle.
trust_bundle_id() {
  local j q
  dry && return 0
  q=$(printf 'Name -eq "%s"' "$(tb_name)" | jq -sRr @uri)
  if ! j=$(api GET "/TrustBundles?QueryString=$q&PageReturned=1&ReturnLimit=50" 2>/dev/null); then
    [ "$(api_code)" = 404 ] && return 0
    warn "could not list the trust bundles (HTTP $(api_code)): $(api_reason)"
    return 1
  fi
  printf '%s' "$j" | jq -e 'type == "array"' >/dev/null 2>&1 || { warn "unexpected answer while listing trust bundles (not a JSON array)"; return 1; }
  printf '%s' "$j" | jq -r --arg n "$(tb_name)" '[.[] | select(.Name == $n) | .Id] | first // empty'
}

# trust_bundle_ensure CERT_ID... : the run's trust bundle exists and holds these certificates
trust_bundle_ensure() {
  local id body have c missing=""
  if dry; then dsay "create trust bundle $(tb_name) holding the test root (Command 26+ chains only to a trusted root)"; return 0; fi
  id=$(trust_bundle_id) || return 1
  body=$(mktemp "$TMPD/tb.XXXXXX") || return 1
  if [ -z "$id" ]; then
    printf '%s\n' "$@" | jq -R 'tonumber' | jq -s --arg n "$(tb_name)" \
      '{Name:$n, Description:"e2e suite: root of the throwaway test PKI (removed by cleanup.sh)", CertificateIds:.}' > "$body"
    id=$(api POST /TrustBundles "$body" | jq -r '.Id // empty')
    rm -f "$body"
    [ -n "$id" ] || return 1
  else
    have=$(api GET "/TrustBundles/$id" | jq -r '.CertificateIds[]?') || { rm -f "$body"; return 1; }
    for c in "$@"; do printf '%s\n' "$have" | grep -x "$c" >/dev/null || missing="$missing $c"; done
    if [ -n "$missing" ]; then
      # shellcheck disable=SC2086
      printf '%s\n' $missing | jq -R 'tonumber' | jq -s '{Certificates: map({CertificateId: .})}' > "$body"
      api POST "/TrustBundles/$id/Certificates" "$body" >/dev/null || { rm -f "$body"; return 1; }
    fi
    rm -f "$body"
  fi
  state_set tb.id "$id"
}

# delete_trust_bundle : remove the run's trust bundle (if any). Non-zero when Command cannot be
# asked or refuses the delete.
delete_trust_bundle() {
  local id
  if dry; then dsay "DELETE /TrustBundles/<id> for trust bundle $(tb_name) (if present)"; return 0; fi
  id=$(trust_bundle_id) || return 1
  [ -n "$id" ] || return 0
  api DELETE "/TrustBundles/$id" >/dev/null
}

# chain_len_from_command NAME : how many certificates Command puts in NAME's chain (the chain a
# management Add with the chain sends). Uses the certificate DOWNLOAD (no private key leaves Command).
# Prints 0 when Command answers that it cannot build the chain (0xA0110001). Any other error (an expired
# token, a missing permission, an unknown certificate id) is a non-zero status, so the caller reports
# Command's reason instead of blaming the trust bundle.
chain_len_from_command() {
  local body out code
  body=$(mktemp "$TMPD/dl.XXXXXX") || return 1
  jq -n --argjson id "$(cid "$1")" '{CertID:$id, IncludeChain:true, ChainOrder:"EndEntityFirst"}' > "$body"
  out=$(API_HEADER='x-certificateformat: PEM' api POST /Certificates/Download "$body" 2>/dev/null); code=$(api_code)
  rm -f "$body"
  case $code in
    2??) printf '%s' "$out" | jq -r '.Content // empty' | base64 --decode 2>/dev/null | grep -c 'BEGIN CERTIFICATE' || true ;;
    4??) if grep -F '0xA0110001' "$TMPD/last_err" >/dev/null 2>&1; then printf '0'; else return 1; fi ;;   # "Chain could not be built"
    *)   return 1 ;;
  esac
}

# chain_setup : make sure Command will send the test chain (leaf, intermediate, root) with an Add.
# On Command 26+ the test root goes into the run's trust bundle first. Then the chain is checked with
# leaf3; when Command still cannot build it the phase stops, because every chain case (M1, M2, M5,
# M8a, M8b, M12a, M23b and the "unchanged" checks of M4, M10, M21) would fail for a lab reason.
# E2E_CHAIN_CHECK=off skips this (the chain cases then show whatever Command does).
chain_setup() {
  local ver major root n
  [ "${E2E_CHAIN_CHECK:-on}" = off ] && { say "chain setup skipped (E2E_CHAIN_CHECK=off)"; return 0; }
  if dry; then trust_bundle_ensure; dsay "check that Command builds the test chain (download leaf3 with IncludeChain: 3 certificates)"; return 0; fi
  ver=$(command_version) || die "cannot read the Command version (GET /Status/ApplicationInfo and /License failed)"
  major=$(command_major) || die "cannot parse the Command version '$ver'"
  if [ "$major" -ge 26 ] || [ "${E2E_TRUST_BUNDLE:-auto}" = always ]; then
    root=$(cert_lookup root) || die "cannot look up the test root in Command"
    [ -n "$root" ] || die "the test root is not in Command (it is imported with the leaf PFX files)"
    trust_bundle_ensure "$root" || die "could not create trust bundle $(tb_name) with the test root: $(api_reason)"
    say "Command $ver: test root (Command id $root) is in trust bundle $(tb_name) (id $(state_get tb.id))"
  else
    say "Command $ver: no trust bundle needed before 26.x (E2E_TRUST_BUNDLE=always creates one anyway)"
  fi
  n=$(chain_len_from_command leaf3) || die "could not ask Command for the chain of leaf3: $(api_reason)"
  if [ "$n" != 3 ]; then
    die "Command $ver builds a chain of ${n:-0} certificate(s) for leaf3 instead of 3 (leaf, intermediate, root); every chain case would fail for a lab reason. Check the trust bundle / chain options in Command, or set E2E_CHAIN_CHECK=off"
  fi
  say "Command builds the test chain (leaf3: 3 certificates)"
}

# ------------------------------------------------------------- discovery ----
# disc_submit TYPE CM DIRS IGNORED EXTENSIONS PATTERNS [KUBECONFIG_FILE]
#   Schedules a Command discovery job on the UO. Without KUBECONFIG_FILE the
#   job uses the UO's in-cluster identity (blank server password); with it the
#   given kubeconfig is sent as the server password (scoped-SA cases).
#   Leftover stores of the same client machine are removed first (idempotent).
#   Sets DISC_SCHED to the schedule time sent; pass it to job_register. The time is
#   unique per discovery job of the run (Command's history entry of a discovery job has
#   no ClientMachine, so this time is what tells two jobs of one type apart).
DISC_SCHED=""
disc_submit() {
  local type=$1 cm=$2 dirs=$3 ign=${4:-} ext=${5:-} pat=${6:-} kcf=${7:-} body now
  DISC_SCHED=""
  purge_cm "$cm" || return 1
  if dry; then
    dsay "PUT /CertificateStores/DiscoveryJob type=$type cm=$cm dirs='$dirs' ignored='$ign' extensions='$ext' patterns='$pat'${kcf:+ (scoped service-account kubeconfig as credential)}"
    return 0
  fi
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  while [ "$now" = "${DISC_LAST_SCHED:-}" ]; do sleep 1; now=$(date -u +%Y-%m-%dT%H:%M:%SZ); done
  DISC_LAST_SCHED=$now
  body=$(mktemp "$TMPD/disc.XXXXXX")
  jq -n --arg cm "$cm" --argjson t "$(st_id "$type")" --arg agent "$(state_get agent.id)" --arg now "$now" \
        --arg dirs "$dirs" --arg ign "$ign" --arg ext "$ext" --arg pat "$pat" --arg kcf "$kcf" \
        --rawfile kc "${kcf:-/dev/null}" '
    {ClientMachine:$cm, AgentId:$agent, Type:$t, JobExecutionTimestamp:$now,
     Dirs:$dirs, IgnoredDirs:(if $ign == "" then null else $ign end),
     Extensions:(if $ext == "" then null else $ext end),
     NamePatterns:(if $pat == "" then null else $pat end),
     SymLinks:false, Compatibility:false,
     ServerUsername:{SecretValue:"kubeconfig"}, ServerUseSsl:false}
    + (if $kcf == "" then {} else {ServerPassword:{SecretValue:$kc}} end)' > "$body"
  api PUT /CertificateStores/DiscoveryJob "$body" >/dev/null || { rm -f "$body"; return 1; }
  rm -f "$body"
  DISC_SCHED=$now
}

# ns_live : every namespace name in the cluster, sorted
ns_live() { kube_get get ns -o json | jq -r '.items[].metadata.name' | sort; }

# fixture_only : keep only normalised secret paths in the fixture namespaces
fixture_only() { grep -E "^(${PREFIX}-(a|b|c|ign|empty)|all)/" || true; }
