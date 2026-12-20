#!/usr/bin/env bash
# Artemis Quiver — MCP playground driver.
#
# Drives the REAL `quiver` MCP server (stdio transport, exactly as Claude
# Desktop/Code or Cursor would) against the local, deliberately-vulnerable lab
# (../../test-target) and exercises the ENTIRE stdio tool catalogue end to end —
# every one of the 73 tools a scoped, untrusted stdio client can reach.
#
# It launches quiver scoped to the lab host, then walks the whole workflow a
# human operator would: proxy up, drive real traffic through it, inspect and
# rewrite that history, replay with the Repeater, crawl, brute-force paths,
# scan (passive + active) into real findings, triage them, fan out an Intruder
# sweep with grep-extract, judge token randomness with the Sequencer, pause and
# edit live traffic (HTTP *and* WebSocket) with the Interceptor, record/replay a
# login Macro, bind a session-handling rule, shelve items in the Organizer, jot
# agent notes, tune rate limits, configure the OAST Collaborator, mint CSRF and
# clickjacking PoCs, search the docs, and list plugins.
#
#   # start the lab first (either one):
#   (cd ../lab && docker compose up --build -d)       # Docker
#   (cd ../../test-target && node server.js &)         # bare Node
#
#   ./playground.sh            # drive quiver against it
#
# The script auto-starts a bare-Node lab if nothing is listening and `node` is
# available, and stops it on exit. Everything is overridable by env var:
#   QUIVER         path to the quiver binary (default: ../../target/{debug,release}/quiver)
#   LAB_HTTP       lab base URL           (default http://127.0.0.1:4000)
#   LAB_HOST       lab host               (default 127.0.0.1)
#   LAB_PORT       lab HTTP port          (default 4000)
#   SCOPE_SUFFIX   host suffix to authorize (default = LAB_HOST)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

LAB_HTTP=${LAB_HTTP:-http://127.0.0.1:4000}
LAB_HOST=${LAB_HOST:-127.0.0.1}
LAB_PORT=${LAB_PORT:-4000}
SCOPE_SUFFIX=${SCOPE_SUFFIX:-$LAB_HOST}

# Locate the quiver binary.
QUIVER=${QUIVER:-}
if [ -z "$QUIVER" ]; then
  for c in "$ROOT/target/debug/quiver" "$ROOT/target/release/quiver" \
           "$ROOT/target/debug/quiver.exe" "$ROOT/target/release/quiver.exe"; do
    [ -x "$c" ] && QUIVER="$c" && break
  done
fi

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
dim()  { printf '\033[2m%s\033[0m\n' "$*"; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing required tool '$1'"; }
need jq; need base64; need curl
[ -n "$QUIVER" ] && [ -x "$QUIVER" ] || die "quiver binary not found. Build it: cargo build -p quiver (then set \$QUIVER or expect target/debug/quiver)"

b64() { base64 | tr -d '\n'; }   # macOS base64 doesn't wrap; GNU does — strip either way.
HAVE_NODE=0; command -v node >/dev/null 2>&1 && HAVE_NODE=1

# --- lab lifecycle ------------------------------------------------------------
LAB_PID=""
lab_up() { curl -fsS -o /dev/null --max-time 2 "$LAB_HTTP/api/items" 2>/dev/null; }
cleanup() {
  [ -n "${QUIVER_IN_FD:-}" ] && exec 3>&- 2>/dev/null || true
  [ -n "${QPID:-}" ] && kill "$QPID" 2>/dev/null || true
  [ -n "$LAB_PID" ] && { kill "$LAB_PID" 2>/dev/null || true; echo; dim "stopped the bare-Node lab we started (pid $LAB_PID)"; }
  [ -n "${WORK:-}" ] && rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

bold "0. Lab target"
if lab_up; then
  echo "   lab is up at $LAB_HTTP"
elif [ "$HAVE_NODE" = 1 ] && [ -f "$ROOT/test-target/server.js" ]; then
  echo "   nothing listening — starting a bare-Node lab from test-target/"
  ( cd "$ROOT/test-target" && [ -d node_modules ] || npm install >/dev/null 2>&1 || true )
  # `exec` so $! is node's own pid (not a wrapper subshell that would orphan it).
  ( cd "$ROOT/test-target" && exec node server.js >/tmp/artemis-lab.$$.log 2>&1 ) &
  LAB_PID=$!
  for _ in $(seq 1 30); do lab_up && break; sleep 0.5; done
  lab_up || die "lab did not come up — see /tmp/artemis-lab.$$.log"
  echo "   lab started (pid $LAB_PID)"
else
  die "lab not reachable at $LAB_HTTP and can't auto-start. Start it: (cd ../lab && docker compose up --build) or (cd ../../test-target && node server.js &)"
fi

# --- quiver over stdio --------------------------------------------------------
# Scope over stdio is set OUT OF BAND via env vars (the scope.set tool is
# withheld from untrusted stdio clients). This is exactly how an operator scopes
# a real MCP harness (Claude Desktop/Code, Cursor, …) — see ../../docs/API.md.
WORK="$(mktemp -d)"
REQ="$WORK/req.fifo"; OUT="$WORK/out.jsonl"; ERR="$WORK/quiver.log"

bold "1. Launching quiver (stdio), scoped to $SCOPE_SUFFIX"
echo "   $QUIVER --data-dir $WORK/data"
echo "   env: ARTEMIS_SCOPE_SUFFIXES=$SCOPE_SUFFIX  ARTEMIS_ALLOW_PRIVATE_TARGETS=1"

# Drive quiver's stdio over a real OS pipe. On bash 4+ we use a coprocess, whose
# pipes work everywhere — including Git Bash on Windows, where an MSYS named pipe
# (mkfifo) can't bridge to the native quiver.exe and would deadlock the handshake.
# On older bash (e.g. macOS's stock 3.2, which has no `coproc`) we fall back to a
# FIFO for input plus a file for output.
if [ "${BASH_VERSINFO:-0}" -ge 4 ]; then
  TRANSPORT=coproc
  # `eval` keeps bash 3.2 from parsing `coproc`, which it rejects as a syntax error.
  eval 'coproc QUIVER_CO {
    exec env ARTEMIS_SCOPE_SUFFIXES="$SCOPE_SUFFIX" \
             ARTEMIS_ALLOW_PRIVATE_TARGETS=1 \
             ARTEMIS_LOG=warn \
      "$QUIVER" --data-dir "$WORK/data" --log-level warn 2>"$ERR"
  }'
  QPID=$QUIVER_CO_PID
  QIN=${QUIVER_CO[1]}; QOUT=${QUIVER_CO[0]}
else
  TRANSPORT=fifo
  mkfifo "$REQ"; : > "$OUT"
  ARTEMIS_SCOPE_SUFFIXES="$SCOPE_SUFFIX" \
  ARTEMIS_ALLOW_PRIVATE_TARGETS=1 \
  ARTEMIS_LOG=warn \
    "$QUIVER" --data-dir "$WORK/data" --log-level warn <"$REQ" >"$OUT" 2>"$ERR" &
  QPID=$!
  # RDWR open never blocks and holds quiver's stdin open on fd 3.
  exec 3<>"$REQ"; QUIVER_IN_FD=3
fi

ID=0; NEXT=1; RESP=""
send() {
  if [ "$TRANSPORT" = coproc ]; then printf '%s\n' "$1" >&"$QIN"; else printf '%s\n' "$1" >&3; fi
}
# Wait for the JSON-RPC response whose id == $1 (timeout $2 s). Sets $RESP.
wait_id() {
  local want="$1" timeout="${2:-30}" deadline total line id
  deadline=$(( $(date +%s) + timeout ))
  if [ "$TRANSPORT" = coproc ]; then
    # Read quiver's stdout line by line straight off the coprocess pipe. The
    # per-read timeout tracks the remaining deadline (not a fixed 1s): a single
    # response line can be large — tools/list is ~74 KB — and bash reads it a
    # byte at a time, so a short timeout would truncate it mid-line.
    local rem
    while :; do
      rem=$(( deadline - $(date +%s) )); [ "$rem" -lt 1 ] && break
      if IFS= read -r -t "$rem" line <&"$QOUT"; then
        [ -z "$line" ] && continue
        id=$(printf '%s' "$line" | jq -r 'if type=="object" then (.id//empty) else empty end' 2>/dev/null || true)
        [ "$id" = "$want" ] && { RESP="$line"; return 0; }
      else
        kill -0 "$QPID" 2>/dev/null || { echo "   quiver exited early; log:"; sed 's/^/     /' "$ERR"; return 1; }
      fi
    done
  else
    while [ "$(date +%s)" -le "$deadline" ]; do
      kill -0 "$QPID" 2>/dev/null || { echo "   quiver exited early; log:"; sed 's/^/     /' "$ERR"; return 1; }
      total=$(wc -l < "$OUT" | tr -d ' ')
      if [ "${total:-0}" -ge "$NEXT" ]; then
        while IFS= read -r line; do
          [ -z "$line" ] && continue
          id=$(printf '%s' "$line" | jq -r 'if type=="object" then (.id//empty) else empty end' 2>/dev/null || true)
          if [ "$id" = "$want" ]; then NEXT=$(( total + 1 )); RESP="$line"; return 0; fi
        done < <(sed -n "${NEXT},${total}p" "$OUT")
        NEXT=$(( total + 1 ))
      fi
      sleep 0.1
    done
  fi
  RESP=""; return 1
}
# tool call: $1=name $2=args(JSON) [$3=timeout]. Prints the result's inner JSON
# (the text content), and leaves it in $RESULT.
RESULT=""
CALLED_TOOLS=""
call() {
  [ -n "$CALLED_TOOLS" ] && printf '%s\n' "$1" >> "$CALLED_TOOLS"
  ID=$(( ID + 1 ))
  local req
  req=$(jq -cn --argjson id "$ID" --arg n "$1" --argjson a "$2" \
        '{jsonrpc:"2.0",id:$id,method:"tools/call",params:{name:$n,arguments:$a}}')
  send "$req"
  wait_id "$ID" "${3:-40}" || { echo "   (no response for $1)"; RESULT=""; return 1; }
  if printf '%s' "$RESP" | jq -e '.error' >/dev/null 2>&1; then
    RESULT=""; printf '   \033[31m%s error:\033[0m %s\n' "$1" "$(printf '%s' "$RESP" | jq -c '.error')"; return 1
  fi
  RESULT=$(printf '%s' "$RESP" | jq -r '.result.content[0].text // empty')
  return 0
}
# Non-fatal call: never aborts the run (set -e safe). RESULT is "" on failure.
try() { "$@" || true; }
# Pretty-print $RESULT as JSON (filter optional); never aborts.
show()  { [ -n "${RESULT:-}" ] && printf '%s' "$RESULT" | jq "${1:-.}" 2>/dev/null; return 0; }
showc() { [ -n "${RESULT:-}" ] && printf '%s' "$RESULT" | jq -c "${1:-.}" 2>/dev/null; return 0; }
# Extract a scalar from $RESULT via a jq path expression; "" if absent or on error.
pick()  { [ -n "${RESULT:-}" ] && printf '%s' "$RESULT" | jq -r "try ($1) // empty" 2>/dev/null || true; }
# Drive a request THROUGH quiver's proxy so it lands in captured history
# (and, with interception on, pauses). Non-fatal; bounded.
pxcurl() { curl -s --max-time 8 --proxy "http://$PROXY_ADDR" "$@" >/dev/null 2>&1 || true; }

# From here the script is a long interactive walk full of `… | head`, `| grep`
# and `| base64 -d` pipelines whose leading stage legitimately SIGPIPEs or finds
# no match. Keep `-e`/`-u` (real mistakes still abort) but drop `pipefail` so a
# truncated or empty pipeline stage can't kill the walkthrough mid-tour.
set +o pipefail

# Handshake.
ID=$(( ID + 1 ))
send "$(jq -cn --argjson id "$ID" '{jsonrpc:"2.0",id:$id,method:"initialize",params:{protocolVersion:"2024-11-05",capabilities:{},clientInfo:{name:"quiver-playground",version:"1"}}}')"
wait_id "$ID" 15 || die "initialize failed; quiver log:\n$(cat "$ERR")"
SRV=$(printf '%s' "$RESP" | jq -r '.result.serverInfo | "\(.name) \(.version)"')
send '{"jsonrpc":"2.0","method":"notifications/initialized"}'
echo "   handshake ok — server: $SRV"

bold "2. tools/list — the stdio catalogue"
ID=$(( ID + 1 ))
send "$(jq -cn --argjson id "$ID" '{jsonrpc:"2.0",id:$id,method:"tools/list"}')"
wait_id "$ID" 20 || die "tools/list failed"
N=$(printf '%s' "$RESP" | jq '.result.tools | length')
echo "   $N tools exposed over stdio"
if [ "$N" = 73 ]; then echo "   ✓ expected 73 (full 79-tool catalogue minus 6 withheld from untrusted stdio)"; \
  else echo "   ⚠ expected 73, got $N"; fi
# Remember the catalogue so we can tick off coverage at the end.
ALL_TOOLS="$WORK/all.txt"; printf '%s' "$RESP" | jq -r '.result.tools[].name' | sort > "$ALL_TOOLS"
column -c 80 "$ALL_TOOLS" 2>/dev/null || cat "$ALL_TOOLS"
CALLED_TOOLS="$WORK/called.txt"; : > "$CALLED_TOOLS"   # call() records into this from here on

bold "3. scope.get — the authorized scope (set out of band)"
call scope.get '{}' && show

bold "4. docs.search — the bundled Artemis user guide is queryable in-band"
try call docs.search '{"query":"intruder attack types","limit":3}'
show '.items[]? | "     \(.anchor)  (score \(.score|.*100|round/100))"'; echo "   hits: $(pick '.items|length')"

bold "5. proxy.start / proxy.status — bring up the intercepting proxy"
call proxy.start '{"listen":"127.0.0.1:0"}' && PROXY_ADDR=$(pick '.listen')
echo "   listening on $PROXY_ADDR"
try call proxy.status '{}'; echo "   status: running=$(pick '.running')  listen=$(pick '.listen')  CA=$([ -n "$(pick '.ca_pem')" ] && echo present || echo none)"

bold "6. Drive real traffic THROUGH the proxy (populates captured history)"
# These exercise the proxy as a true forward/MITM proxy — the same path a
# browser or the desktop app takes. Each lands as a captured exchange.
pxcurl "$LAB_HTTP/api/items"
pxcurl "$LAB_HTTP/api/reflect?q=<script>alert(1)</script>"       # reflected XSS
pxcurl "$LAB_HTTP/api/no-sec-headers"                            # missing headers
pxcurl "$LAB_HTTP/api/role?u=admin"                              # sets session cookie
pxcurl "$LAB_HTTP/api/user?id=1%27"                              # error-based SQLi
pxcurl -X POST -H 'content-type: application/json' -d '{"username":"admin"}' "$LAB_HTTP/api/login"
sleep 1
try call proxy.list_requests '{"limit":20}'
echo "   captured exchanges:"
show '.rows[]? | "     [\(.id[0:8])] \(.method) \(.status // "-") \(.path)"'
EX_FIRST=$(pick '.rows[0].id')
EX_REFLECT=$(printf '%s' "$RESULT" | jq -r 'try (.rows[] | select((.path // "")|test("reflect")) | .id) // empty' 2>/dev/null | head -1)
EX_LOGIN=$(printf '%s' "$RESULT" | jq -r 'try (.rows[] | select((.path // "")|test("login")) | .id) // empty' 2>/dev/null | head -1)
echo "   reusing exchange ids — first=${EX_FIRST:0:8} reflect=${EX_REFLECT:0:8} login=${EX_LOGIN:0:8}"

bold "7. proxy.get_exchange — full request + response bytes for one exchange"
if [ -n "$EX_FIRST" ]; then
  try call proxy.get_exchange "$(jq -cn --arg i "$EX_FIRST" '{id:$i,max_body_bytes:512}')"
  REQLINE=$(pick '.request_b64' | base64 --decode 2>/dev/null | head -1 | tr -d '\r')
  echo "   request line: $REQLINE"
  echo "   response bytes: $(pick '.response_b64' | base64 --decode 2>/dev/null | wc -c | tr -d ' ')"
fi

bold "8. proxy rewrite rules — match-and-replace on in-flight traffic"
REWRITE='[{"enabled":true,"direction":"request","target":{"kind":"header_value","name":"User-Agent"},"match_type":"literal","match_text":"curl","replace_text":"quiver-playground"}]'
try call proxy.rewrite_rules_set "$(jq -cn --argjson r "$REWRITE" '{rules:$r}')"
try call proxy.rewrite_rules_get '{}'; echo "   active rewrite rules: $(pick '.rules|length')"
SAMPLE_REQ=$(printf 'GET /x HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.0\r\n\r\n' "$LAB_HOST" | b64)
try call proxy.rewrite_test "$(jq -cn --argjson rule "$(echo "$REWRITE" | jq '.[0]')" --arg s "$SAMPLE_REQ" \
      '{rule:$rule, sample_b64:$s, direction:"request"}')"
echo "   rewrite_test: applied $(pick '.applications') time(s); UA now → $(pick '.after_b64' | base64 --decode 2>/dev/null | grep -i '^User-Agent' | tr -d '\r')"

bold "9. repeater.send + repeater.from_exchange — replay requests"
RAW=$(printf 'GET /api/jwt HTTP/1.1\r\nHost: %s:%s\r\nAccept: application/json\r\n\r\n' "$LAB_HOST" "$LAB_PORT" | b64)
call repeater.send "$(jq -cn --arg h "$LAB_HOST" --argjson p "$LAB_PORT" --arg r "$RAW" \
      '{scheme:"http",host:$h,port:$p,raw_b64:$r}')"
if [ -n "$RESULT" ]; then
  echo "   HTTP $(pick '.status')  (${LAB_HTTP}/api/jwt)"
  JWT=$(echo "$RESULT" | jq -r '.raw_b64' | base64 --decode 2>/dev/null | tr -d '\r' | awk 'f;/^$/{f=1}' | jq -r '.token // empty' 2>/dev/null || true)
  [ -n "$JWT" ] && dim "   token: ${JWT:0:48}…"
fi
if [ -n "$EX_FIRST" ]; then
  try call repeater.from_exchange "$(jq -cn --arg i "$EX_FIRST" '{exchange_id:$i}')"
  echo "   from_exchange loaded exchange ${EX_FIRST:0:8} for editing/replay"
fi

bold "10. sitemap.get + target.analyze — aggregate the attack surface seen so far"
try call sitemap.get '{}'; echo "   sitemap nodes: $(pick '.nodes|length')"
try call target.analyze "$(jq -cn --arg h "$LAB_HOST" '{host:$h}')"
echo "   target.analyze: paths=$(pick '.paths|length')  params=$(pick '.params|length')  auth_surfaces=$(pick '.auth_surfaces|length')"

bold "11. crawler.start / crawler.status — spider the site tree"
call crawler.start "$(jq -cn --arg u "$LAB_HTTP/site/" '{seeds:[$u],max_depth:3}')"
CID=$(pick '.crawl_id')
echo "   crawl_id: $CID  (seeded $LAB_HTTP/site/)"
sleep 2
if [ -n "$CID" ]; then
  try call crawler.status "$(jq -cn --arg c "$CID" '{crawl_id:$c}')"
  echo "   status=$(pick '.status')  pages=$(pick '.pages_seen')  requests=$(pick '.requests_sent')  nodes=$(pick '.nodes')"
fi

bold "12. discovery.run — brute-force a few paths"
try call discovery.run "$(jq -cn --arg b "$LAB_HTTP/" \
      '{base:$b,words:["api","admin","site","secret","login","status","robots.txt"]}')" 50
echo "   hits:"; show '.hits[]? | "     \(.method) \(.url)"'

bold "13. scanner — list checks, passive + active scan → real findings"
try call scanner.list_checks '{}'; echo "   checks available: passive=$(pick '.passive|length') active=$(pick '.active|length')"
try call scanner.passive_enable '{"enabled":true}' && echo "   passive scanning enabled"
# Seed a couple of vulnerable exchanges via the crawler so we have something to scan.
try call crawler.start "$(jq -cn --arg a "$LAB_HTTP/api/reflect?q=probe" --arg b "$LAB_HTTP/api/no-sec-headers" \
      '{seeds:[$a,$b],max_depth:0}')"
REFLECT_EX=$(printf '%s' "$RESULT" | jq -r 'try (.nodes[] | select(.url|test("reflect")) | .exchange_id) // empty' 2>/dev/null | head -1)
[ -z "$REFLECT_EX" ] && REFLECT_EX="$EX_REFLECT"
echo "   reflected-input exchange to scan: ${REFLECT_EX:0:8}"
sleep 1
if [ -n "$REFLECT_EX" ] && [ "$REFLECT_EX" != "null" ]; then
  try call scanner.active_scan "$(jq -cn --arg e "$REFLECT_EX" '{exchange_id:$e}')" 90
  echo "   active scan: $(pick '.jobs') jobs, $(pick '.finding_ids|length') finding(s)"
fi
sleep 3
try call scanner.status '{}'
echo "   scanner: $(showc '{passive_enabled,active_checks,passive_checks,findings_by_severity}')"

bold "14. scanner schedules — create / list / disable / delete a recurring scan"
try call scanner.schedule "$(jq -cn --arg u "$LAB_HTTP/site/" \
      '{name:"nightly-site-crawl",cron:"0 3 * * *",kind:"crawl",target:$u}')"
SCHED_ID=$(pick '.id')
echo "   created schedule id=${SCHED_ID:0:8}"
try call scanner.schedules '{}'; echo "   schedules: $(pick '.schedules|length')"
if [ -n "$SCHED_ID" ]; then
  try call scanner.schedule_set_enabled "$(jq -cn --arg i "$SCHED_ID" '{id:$i,enabled:false}')" && echo "   disabled ${SCHED_ID:0:8}"
  try call scanner.schedule_delete "$(jq -cn --arg i "$SCHED_ID" '{id:$i}')" && echo "   deleted ${SCHED_ID:0:8}"
fi

bold "15. decoder — transform / list_ops / smart (auto-detect)"
call decoder.transform "$(jq -cn --arg i "$(printf 'artemis' | b64)" '{input_b64:$i,op:"base64",direction:"encode"}')"
echo "   'artemis' --base64 encode--> $(pick '.output_text')"
try call decoder.list_ops '{}'; echo "   decoder ops available: $(pick '.ops|length')"
try call decoder.smart "$(jq -cn --arg i "$(printf 'YXJ0ZW1pcw==' | b64)" '{input_b64:$i}')"
echo "   smart-decode of 'YXJ0ZW1pcw==' recognised: $(pick '.result.recognised | join(",")')"

bold "16. comparer.diff — diff two responses (word granularity)"
call comparer.diff "$(jq -cn --arg l "$(printf 'role=user id=1' | b64)" --arg r "$(printf 'role=admin id=1' | b64)" \
      '{left_b64:$l,right_b64:$r,granularity:"word"}')"
echo "   similarity=$(pick '.similarity')  added=$(pick '.added')  removed=$(pick '.removed')"

bold "17. intruder — fan out a sniper sweep with grep-extract"
# §markers§ delimit the one insertion point (Burp convention). We vary the
# username on /api/role and grep the Set-Cookie session token out of each
# response into a named column, plus flag any admin role.
ITEMPL=$(printf 'GET /api/role?u=\xc2\xa7admin\xc2\xa7 HTTP/1.1\r\nHost: %s:%s\r\nAccept: application/json\r\n\r\n' "$LAB_HOST" "$LAB_PORT" | b64)
GREP='{"match_rule":{"pattern":"\"role\":\"admin\"","case_insensitive":false},"extract_rules":[{"name":"session","pattern":"session=([A-Za-z0-9]+)","scope":"headers_only","group":1}]}'
call intruder.launch "$(jq -cn --arg h "$LAB_HOST" --argjson p "$LAB_PORT" --arg t "$ITEMPL" --argjson g "$GREP" \
      '{scheme:"http",host:$h,port:$p,raw_template_b64:$t,attack_type:"sniper",
        payload_sets:[{kind:"list",values:["admin","alice","bob","root","administrator","guest"]}],
        grep_config:$g, concurrency:4}')" 60
ATTACK=$(pick '.attack_id')
echo "   attack_id=$ATTACK"
sleep 2
if [ -n "$ATTACK" ]; then
  try call intruder.get_results "$(jq -cn --arg a "$ATTACK" '{attack_id:$a,limit:10}')"
  echo "   progress: state=$(pick '.state')  sent=$(pick '.sent')/$(pick '.total')"
  show '.rows[]? | "     seq=\(.seq) payload=\(.payload_preview) status=\(.status) len=\(.response_length)"'
fi
# test a payload processor in isolation (no attack), then show cancel works.
try call intruder.test_processor "$(jq -cn --arg s "$(printf 'admin' | b64)" '{config:{kind:"base64_encode"},sample_b64:$s}')"
echo "   test_processor base64_encode('admin') -> $(pick '.printable_preview')"
# Launch a longer (numeric) sweep and immediately cancel it.
call intruder.launch "$(jq -cn --arg h "$LAB_HOST" --argjson p "$LAB_PORT" \
      --arg t "$(printf 'GET /api/user?id=\xc2\xa71\xc2\xa7 HTTP/1.1\r\nHost: %s:%s\r\n\r\n' "$LAB_HOST" "$LAB_PORT" | b64)" \
      '{scheme:"http",host:$h,port:$p,raw_template_b64:$t,attack_type:"sniper",
        payload_sets:[{kind:"numeric_range",start:1,end:5000}], concurrency:1, timeout_ms:2000}')" 20 || true
ATTACK2=$(pick '.attack_id')
if [ -n "$ATTACK2" ]; then
  try call intruder.cancel "$(jq -cn --arg a "$ATTACK2" '{attack_id:$a}')" && echo "   cancelled long attack ${ATTACK2:0:8}"
fi

bold "18. sequencer — randomness battery over captured tokens"
# Collect the deliberately-weak sequential tokens and judge their entropy.
TOKS=$(curl -s --max-time 5 "$LAB_HTTP/api/weak-tokens" | head -40 | while IFS= read -r t; do [ -n "$t" ] && printf '%s' "$t" | b64 && echo; done | jq -R . | jq -cs .)
try call sequencer.analyze "$(jq -cn --argjson t "$TOKS" '{tokens_b64:$t}')" 60
echo "   weak-token verdict: $(pick 'to_entries[0].value.overall')  (char-entropy≈$(pick 'to_entries[0].value.char_entropy'))"
if [ -n "$ATTACK" ]; then
  try call sequencer.collect_from_intruder "$(jq -cn --arg a "$ATTACK" '{attack_id:$a,extract:"session"}')" 60
  echo "   session-column verdict: $(pick '.session.overall // (to_entries[0].value.overall)')"
fi

bold "19. findings — create / get / update / list (triage workflow)"
try call findings.create "$(jq -cn --arg h "$LAB_HOST" --argjson p "$LAB_PORT" \
      '{rule_id:"demo.manual",name:"Playground manual finding",severity:"info",confidence:"certain",
        scheme:"http",host:$h,port:$p,path:"/api/role",detail:"Filed by the playground to show the triage API."}')"
FID=$(pick '.id')
echo "   created finding id=${FID:0:8}"
if [ -n "$FID" ]; then
  try call findings.get "$(jq -cn --arg i "$FID" '{id:$i}')"; echo "   get: [$(pick '.finding.severity')] $(pick '.finding.name')"
  try call findings.update "$(jq -cn --arg i "$FID" '{id:$i,status:"confirmed"}')" && echo "   marked confirmed"
fi
try call findings.list '{}'
show '.findings[]? | "   [\(.severity|ascii_upcase)] \(.name)  \(.path)  (\(.rule_id), \(.confidence))"'
echo "   total: $(pick '.findings|length') finding(s)"

bold "20. Interceptor (HTTP) — pause, inspect, forward and drop live requests"
try call intercept.rules_set "$(jq -cn '{rules:[{action:"intercept",method:"GET"}],default_action:"forward"}')"
try call intercept.rules_get '{}'; echo "   rules: default=$(pick '.default_action')  count=$(pick '.rules|length')"
try call intercept.set_enabled '{"enabled":true}' && echo "   interception ON (GET paused)"
# Fire a GET through the proxy in the background — it will pause.
( curl -s --max-time 12 --proxy "http://$PROXY_ADDR" "$LAB_HTTP/api/items" >/dev/null 2>&1 || true ) &
BG1=$!
for _ in $(seq 1 20); do try call intercept.list '{}'; [ -n "$(pick '.items[0].id')" ] && break; sleep 0.3; done
IID=$(pick '.items[0].id')
echo "   paused item: id=${IID:0:8} $(pick '.items[0].method') $(pick '.items[0].path')"
if [ -n "$IID" ]; then
  try call intercept.get "$(jq -cn --arg i "$IID" '{id:$i}')"; echo "   editor bytes present: $([ -n "$(pick '.raw_b64')" ] && echo yes || echo no)"
  try call intercept.forward "$(jq -cn --arg i "$IID" '{id:$i}')" && echo "   forwarded ${IID:0:8}"
fi
wait "$BG1" 2>/dev/null || true
# Now drop one.
( curl -s --max-time 12 --proxy "http://$PROXY_ADDR" "$LAB_HTTP/api/secret" >/dev/null 2>&1 || true ) &
BG2=$!
for _ in $(seq 1 20); do try call intercept.list '{}'; [ -n "$(pick '.items[0].id')" ] && break; sleep 0.3; done
DID=$(pick '.items[0].id')
if [ -n "$DID" ]; then try call intercept.drop "$(jq -cn --arg i "$DID" '{id:$i}')" && echo "   dropped ${DID:0:8} (client gets a synthesised error)"; fi
wait "$BG2" 2>/dev/null || true
try call intercept.set_enabled '{"enabled":false}' && echo "   interception OFF"

bold "21. Interceptor (WebSocket) — pause / edit / drop live WS frames"
WS_EX=""
if [ "$HAVE_NODE" = 1 ] && [ -f "$HERE/ws-probe.js" ]; then
  try call intercept.ws_set_enabled '{"enabled":true}' && echo "   WS interception ON"
  PROXY_PORT=${PROXY_ADDR##*:}
  # NB: pass the ws path slash-less ("ws-echo") so Git Bash/MSYS doesn't mangle
  # a leading "/" into a Windows path; ws-probe.js re-adds the slash.
  node "$HERE/ws-probe.js" 127.0.0.1 "$PROXY_PORT" "$LAB_HOST" "$LAB_PORT" ws-echo "hello-quiver" 7000 2>"$WORK/wsprobe.log" &
  WSBG=$!
  for _ in $(seq 1 24); do try call intercept.ws_pending '{}'; [ -n "$(pick '.frames[0].exchange_id')" ] && break; sleep 0.3; done
  WPEX=$(pick '.frames[0].exchange_id'); WPSEQ=$(pick '.frames[0].seq')
  if [ -n "$WPEX" ]; then
    echo "   paused WS frame: exch=${WPEX:0:8} seq=$WPSEQ dir=$(pick '.frames[0].direction') preview=$(pick '.frames[0].preview')"
    WS_EX="$WPEX"
    try call intercept.ws_forward "$(jq -cn --arg e "$WPEX" --argjson s "${WPSEQ:-0}" --arg p "$(printf 'EDITED-by-quiver' | b64)" \
          '{exchange_id:$e,seq:$s,payload_b64:$p}')" && echo "   forwarded WS frame with an edited payload"
    # The next frame should pause too — drop it.
    for _ in $(seq 1 16); do try call intercept.ws_pending '{}'; [ -n "$(pick '.frames[0].exchange_id')" ] && break; sleep 0.3; done
    DEX=$(pick '.frames[0].exchange_id'); DSEQ=$(pick '.frames[0].seq')
    if [ -n "$DEX" ]; then try call intercept.ws_drop "$(jq -cn --arg e "$DEX" --argjson s "${DSEQ:-0}" '{exchange_id:$e,seq:$s}')" && echo "   dropped a WS frame"; fi
  else
    echo "   (no WS frame paused — $(tr '\n' ' ' < "$WORK/wsprobe.log" 2>/dev/null))"
  fi
  try call intercept.ws_set_enabled '{"enabled":false}'
  wait "$WSBG" 2>/dev/null || true
else
  echo "   (skipped live WS drive — node or ws-probe.js unavailable; calling read-only WS tools)"
  try call intercept.ws_set_enabled '{"enabled":true}'
  try call intercept.ws_pending '{}'; echo "   ws_pending: $(pick '.frames|length') frame(s)"
  try call intercept.ws_set_enabled '{"enabled":false}'
fi

bold "22. proxy.ws_frames — page through captured WebSocket frames"
if [ -n "$WS_EX" ]; then
  try call proxy.ws_frames "$(jq -cn --arg e "$WS_EX" '{exchange_id:$e,limit:10}')"
  show '.frames[]? | "     #\(.seq) \(.direction) opcode=\(.opcode) \(.size)B  \(.preview)"'
else
  dim "   no captured WS exchange this run — nothing to page"
fi

bold "23. macros — record a login flow and replay it"
MID=""
if [ -n "$EX_LOGIN" ]; then
  try call macros.record "$(jq -cn --arg i "$EX_LOGIN" '{name:"admin-login",exchange_ids:[$i]}')"
  MID=$(pick '.macro_id // .id')
  echo "   recorded macro id=${MID:0:8} (from exchange ${EX_LOGIN:0:8})"
  try call macros.list '{}'; echo "   macros: $(pick '.macros|length')"
  if [ -n "$MID" ]; then try call macros.replay "$(jq -cn --arg m "$MID" '{macro_id:$m}')" && echo "   replayed macro ${MID:0:8}"; fi
else
  echo "   (no captured login exchange to record from)"
  try call macros.list '{}'
fi

bold "24. session_rules — bind a session-handling rule (+ cookie jar)"
SR_ARGS=$(jq -cn --arg h "$LAB_HOST" --arg m "$MID" \
      '{name:"keep-admin-session",tools:["scanner","intruder","repeater"],host_suffix:$h}
       + (if $m=="" then {} else {macro_id:$m} end)')
try call session_rules.set "$SR_ARGS"
SRID=$(pick '.id')
echo "   session rule id=${SRID:0:8}"
try call session_rules.list '{}'; echo "   rules: $(pick '.rules|length')"
if [ -n "$SRID" ]; then try call session_rules.cookie_jar "$(jq -cn --arg i "$SRID" '{rule_id:$i}')"; echo "   cookie jar: $(pick '.cookies|length // 0') cookie(s)"; fi

bold "25. organizer — shelve a finding, list, re-status, remove"
if [ -n "$FID" ]; then
  try call organizer.add "$(jq -cn --arg r "$FID" '{kind:"finding",ref_id:$r,title:"XSS on /api/reflect",note:"follow up before release"}')"
  OID=$(pick '.id')
  echo "   shelved id=${OID:0:8}"
  try call organizer.list '{}'; echo "   organizer items: $(pick '.items|length')"
  if [ -n "$OID" ]; then
    try call organizer.set_status "$(jq -cn --arg i "$OID" '{id:$i,status:"done"}')" && echo "   marked done"
    try call organizer.remove "$(jq -cn --arg i "$OID" '{id:$i}')" && echo "   removed ${OID:0:8}"
  fi
else
  echo "   (no finding id to shelve)"; try call organizer.list '{}'
fi

bold "26. notes — the agent's working memory"
try call notes.remember '{"content":"Lab /api/role reflects the username into a Set-Cookie session token.","kind":"note"}' && echo "   note pinned"
try call notes.recall '{"limit":5}'; echo "   recalled $(pick '.items|length') note(s)"

bold "27. ratelimit — read and tune the throttle / circuit-breaker"
try call ratelimit.set "$(jq -cn --arg h "$LAB_HOST" '{host:$h,rate_per_sec:50,concurrency:4,breaker_threshold:10}')" && echo "   set per-host limit for $LAB_HOST"
try call ratelimit.get '{}'; echo "   ratelimit: $(showc '{default, hosts: (.hosts|length?)}')"

bold "28. collaborator (OAST) — status / configure / mint payload / poll"
try call collaborator.status '{}'; echo "   status: $(pick '.mode // .status')"
try call collaborator.configure '{"mode":"local"}' && echo "   configured local (loopback) mode — no egress"
try call collaborator.generate_payload '{}'; echo "   payload: $(pick '.host // .url // .payload')"
try call collaborator.poll '{}'; echo "   interactions so far: $(pick '.interactions|length // 0')"

bold "29. PoC generators — CSRF and clickjacking (standalone HTML)"
try call csrf.generate_poc "$(jq -cn --arg u "$LAB_HTTP/api/items" --arg b "$(printf '{"name":"x"}' | b64)" \
      '{method:"POST",url:$u,body_b64:$b,headers:[["content-type","application/json"]]}')"
echo "   CSRF PoC: $(pick '.html' | wc -c | tr -d ' ') bytes of self-submitting HTML ($(pick '.strategy'))"
try call clickbandit.generate "$(jq -cn --arg u "$LAB_HTTP/site/" '{target_url:$u,bait_text:"Click to win",opacity:0.1}')"
echo "   clickjacking PoC: $(pick '.html' | wc -c | tr -d ' ') bytes framing $LAB_HTTP/site/"

bold "30. plugins.list — installed capability-bus plugins"
try call plugins.list '{}'; echo "   plugins installed: $(pick '.plugins|length')"

bold "31. Cleanup — clear captured history and stop the proxy"
try call proxy.clear_history '{}' && echo "   history cleared"
try call proxy.stop '{}' && echo "   proxy stopped"

bold "Coverage"
sort -u "$CALLED_TOOLS" > "$WORK/called.sorted"
NCALL=$(grep -c . "$WORK/called.sorted" || true)
echo "   exercised $NCALL of $N stdio tools"
MISSED=$(grep -vxF -f "$WORK/called.sorted" "$ALL_TOOLS" 2>/dev/null || true)
if [ -n "$MISSED" ]; then
  echo "   not exercised this run:"; printf '%s\n' "$MISSED" | sed 's/^/     - /'
else
  echo "   ✓ every stdio tool was invoked at least once"
fi

bold "Done."
dim "This drove the same binary a real MCP client launches, across the full tool"
dim "surface. To wire a real client up instead, see ./README.md and"
dim "../../docs/harness-configs/ (Claude Desktop/Code, Cursor, …)."
