#!/bin/zsh
#
# preflight_cpu_move.sh -- will THIS node survive its VM landing on a different physical CPU?
#
#   scripts/preflight_cpu_move.sh [--node tcp://127.0.0.1:26657]
#
# RUN IT BEFORE A SCHEDULED HOST MOVE, on every box, while the chain is still up.  Every check here
# is read-only: nothing is written, nothing is broadcast, the node keeps running.
#
# WHY A PREFLIGHT EXISTS AT ALL.  enclave_config/enclave_params_<uid>.json is sealed with the SGX
# unique key, derived from a root key fused into the physical CPU.  A power-cycle onto another
# compute node makes it unreadable -- "cipher: message authentication failed" -- and the
# enclave-born half of it (EnclavePrivK, SealedTableSharedSecret, the watermark, the validator
# latch) has no other copy anywhere except enclave_config/private_params_escrow.json.
#
# recover_enclave_after_cpu_move.sh can put all of that back, but only if the escrow is there, is
# current, and enough OTHER owners of the SS interval key it is wrapped to are reachable.  Each of
# those can be false right now, silently, and the only moment you find out is the moment you need
# it.  That is what this script is for.
#
# THE ONE THAT SURPRISES PEOPLE: there may be NO ESCROW.  escrowKeyDecision refuses to write one to
# an SS key whose other owners cannot reach its threshold, because a restore cannot use this node's
# own share -- it decrypts only with the key being recovered.  The chain's FIRST interval key is
# minted while the genesis pioneer is the only addressable owner, so a thin fleet can run for months
# with no escrow and nothing but one log line about it.  Check 4 is that case.
#
# IT ALSO ANSWERS THE PAST TENSE.  Check 2 asks whether this box has ALREADY moved -- a stranded node
# needs the same facts as a healthy one (escrow, owners, validator key), but calling it "READY" would
# be actively misleading, so the verdict says RECOVER NOW instead and leads with the command.
#
# EXIT: 0 ready for a future move.  4 already moved and recoverable now.  1 one or more checks
# FAILED.  2 usage.  WARNs do not change the exit code; read them anyway.

SCRIPT_DIR="${0:A:h}"
source "$SCRIPT_DIR/../scripts/setup_env.sh" > /dev/null 2>&1

me="preflight_cpu_move.sh"
NODE="${QADENA_NODE:-tcp://127.0.0.1:26657}"
while (( $# )); do
    case "$1" in
        --node) NODE="$2"; shift 2 ;;
        -h|--help) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "$me: unknown argument $1" >&2; exit 2 ;;
    esac
done

typeset -i NFAIL=0 NWARN=0 ALREADY_MOVED=0
SEED_IP=""
ok()   { print -r -- "  ok    $*" }
warn() { print -r -- "  WARN  $*"; (( NWARN++ )) }
bad()  { print -r -- "  FAIL  $*"; (( NFAIL++ )) }
hdr()  { print -r -- ""; print -r -- "$*" }

# Queries go through the binary with explicit flags rather than qadenad_alias: a preflight must never
# touch the keyring or prompt for a passphrase.
q() { "$qadenabin/qadenad" query qadena "$@" --node "$NODE" -o json 2>/dev/null }
rpc() { curl -s --max-time 5 "${NODE/tcp:\/\//http://}/$1" 2>/dev/null }

# tcp_open <host> <port> -- true when a TCP connection is accepted, and ALWAYS bounded.
#
# Two paths because neither is guaranteed: nc is not installed everywhere (without a fallback a
# missing nc makes every owner look unreachable and fails check 8 for a reason that has nothing to do
# with the fleet), and ztcp, though a zsh builtin, has no timeout of its own -- an unroutable owner
# would sit in a SYN retry for over a minute.  `timeout` bounds it at 4s.  Note ztcp takes no -q.
tcp_open() {
    local host=$1 port=$2
    if (( $+commands[nc] )); then
        nc -z -w 3 "$host" "$port" 2>/dev/null
        return $?
    fi
    timeout 4 zsh -fc 'zmodload -F zsh/net/tcp b:ztcp 2>/dev/null
                       ztcp "$1" "$2" 2>/dev/null || exit 1
                       ztcp -c "$REPLY" 2>/dev/null' _ "$host" "$port"
}

# getThreshold, from cmd/qadenad_enclave/enclave.go -- the Shamir threshold for a share count.  Kept
# in step by hand; if that table changes, this one has to change with it.
threshold() {
    local -i n=$1
    if   (( n <= 3  )); then print -r -- 1
    elif (( n <= 6  )); then print -r -- 2
    elif (( n <= 10 )); then print -r -- 3
    elif (( n <= 15 )); then print -r -- 4
    else                     print -r -- 5
    fi
}

print -r -- "preflight_cpu_move.sh -- $(hostname) -- $(date -u +%Y-%m-%dT%H:%M:%SZ)"
print -r -- "node home: $QADENAHOME    querying: $NODE"

# ---------------------------------------------------------------------------------------------
hdr "1. is sealing even CPU-bound on this box?"
# ---------------------------------------------------------------------------------------------
# A debug enclave's "sealing" is a prefix, not an SGX key: it moves to any CPU.  So on a debug box
# none of the rest matters, and saying so is more useful than 12 misleading PASSes.
if ! use_real_enclave "$qadenabin/qadenad_enclave" 2>/dev/null; then
    ok "this is NOT a real-SGX node (debug enclave or no SGX in /proc/cpuinfo)"
    print -r -- ""
    print -r -- "  Sealing is not bound to the CPU here, so a host move breaks nothing."
    print -r -- "  Nothing else to check.  (If you expected real SGX, that itself is the finding:"
    print -r -- "  a debug chain binary verifies real quotes with the debug verifier and accepts"
    print -r -- "  forged ones silently.)"
    exit 0
fi
ok "real SGX enclave -- sealed state belongs to this physical CPU"

PIONEER=$(jq -r '.pioneer_id // empty' "$QADENAHOME/config/node_params.json" 2>/dev/null)
[[ -n "$PIONEER" ]] && ok "pioneer id: $PIONEER" \
    || bad "cannot read pioneer_id from $QADENAHOME/config/node_params.json -- every check below depends on it"

# ---------------------------------------------------------------------------------------------
# ---------------------------------------------------------------------------------------------
hdr "2. has this box ALREADY moved? (pre-flight, or post-mortem?)"
# ---------------------------------------------------------------------------------------------
# WITHOUT THIS, THE WHOLE REPORT IS MIS-FRAMED.  Every check below reads the same either way -- the
# escrow, the owners, the validator key are the preconditions for recovery just as much as they are
# readiness for a future move -- but "READY" is a wrong and dangerous word for a box whose sealed
# state ALREADY belongs to another CPU.  So decide which document this is, first.
#
# READ-ONLY, deliberately.  check_sgx_platform.sh --show never writes; a bare run of it can.  And
# only the three IDENTITY fields are compared here, by string equality: a CPUSVN that merely ROSE is
# a microcode update, not a move, and judging that needs the guard's bytewise walk.  A CPUSVN
# DOWNGRADE is therefore not detected here -- the guard catches it at start.
_fp() { print -r -- "$1" | grep -o "$2=[^ ]*" | head -1 | cut -d= -f2- }
moved_why=()
if [[ -x "$qadenascripts/check_sgx_platform.sh" ]]; then
    _show=$("$qadenascripts/check_sgx_platform.sh" --show 2>&1)
    _now=$(print -r -- "$_show" | sed -n 's/^this machine: *//p')
    _was=$(print -r -- "$_show" | sed -n 's/^recorded: *//p')
    if [[ -z "$_was" || "$_was" == none* ]]; then
        warn "no platform baseline recorded, so the fingerprint cannot be compared (see check 11)"
    else
        for _f in QE_ID PCE_ID AZURE_HOST; do
            _a=$(_fp "$_now" "$_f"); _b=$(_fp "$_was" "$_f")
            [[ -z "$_a" || -z "$_b" || "$_a" == "?" || "$_a" == "-" ]] && continue
            [[ "$_a" != "$_b" ]] && moved_why+=("$_f changed: $_b -> $_a")
        done
        (( ${#moved_why} )) || ok "fingerprint matches the record -- this is the CPU the sealed state belongs to"
    fi
fi
# The two things the node itself says once it has tried and failed.
if [[ -r "$QADENAHOME/logs/qadena.log" ]]; then
    grep -q "sealed state belongs to a different SGX platform" "$QADENAHOME/logs/qadena.log" 2>/dev/null \
        && moved_why+=("the log carries check_sgx_platform.sh's REFUSING TO START")
    grep -q "message authentication failed" "$QADENAHOME/logs/qadena.log" 2>/dev/null \
        && moved_why+=("the log carries 'message authentication failed' -- an enclave already failed to unseal")
fi

if (( ${#moved_why} )); then
    ALREADY_MOVED=1
    bad "THIS BOX HAS ALREADY MOVED -- it needs recovery now, not preparation"
    for _w in "${moved_why[@]}"; do print -r -- "        - $_w"; done
    print -r -- "        Read the rest of this report as RECOVERY PRECONDITIONS, not readiness."
fi

hdr "3. does the DEPLOYED binary write an escrow?"
# ---------------------------------------------------------------------------------------------
# The escrow is only ever written by a build that contains it.  A box running a binary from before
# that commit has no escrow and never will, however long it stays up -- and the fleet has been
# running ahead of the checkout, so this is worth asking of the file on disk, not of git.
if [[ -r "$qadenabin/qadenad_enclave" ]]; then
    if strings "$qadenabin/qadenad_enclave" 2>/dev/null | grep -q "private_params_escrow.json"; then
        ok "qadenad_enclave contains the escrow writer"
    else
        bad "the deployed qadenad_enclave has NO escrow support -- this node cannot survive a CPU move at all; rebuild and redeploy before the move"
    fi
    print -r -- "        built: $(stat -c %y "$qadenabin/qadenad_enclave" 2>/dev/null)"
else
    warn "cannot read $qadenabin/qadenad_enclave"
fi

# ---------------------------------------------------------------------------------------------
hdr "4. the sealed params file (what the move breaks)"
# ---------------------------------------------------------------------------------------------
params=( "$QADENAHOME"/enclave_config/enclave_params_*.json(N) )
if (( ${#params} )); then
    if (( ALREADY_MOVED )); then
        print -r -- "  (info) ${#params} sealed params file(s) -- ALREADY unreadable on this CPU."
        print -r -- "         Not counted as a blocker: it is the condition check 2 reported, and"
        print -r -- "         recovery moves these aside.  Blockers are the checks BELOW."
    else
        ok "${#params} sealed params file(s); the move makes these unreadable, by design"
    fi
    for p in $params; do print -r -- "        $p  ($(stat -c %y "$p"))"; done
else
    warn "no sealed params file -- this node has never initialised an enclave, so there is nothing to lose (and nothing to recover)"
fi
# The stores are deliberately NOT a worry: row keys are stable-sealed and row values AES-GCM, both
# under SealedTableSharedSecret, a software key the escrow restores.  Recovery leaves them in place.
for d in enclave_data enclave_secrets; do
    [[ -d "$QADENAHOME/$d" ]] && ok "$d/ present ($(du -sh "$QADENAHOME/$d" 2>/dev/null | cut -f1)) -- survives the move, do NOT move it aside"
done

# ---------------------------------------------------------------------------------------------
hdr "5. THE ESCROW -- the only thing that can bring the enclave key back"
# ---------------------------------------------------------------------------------------------
escrow="$QADENAHOME/enclave_config/private_params_escrow.json"
ESC_SS="" ESC_PUBK=""
if [[ -s "$escrow" ]]; then
    esc_pioneer=$(jq -r '.PioneerID // empty' "$escrow" 2>/dev/null)
    ESC_SS=$(jq -r '.SSPubKID // empty' "$escrow" 2>/dev/null)
    ESC_PUBK=$(jq -r '.EnclavePubK // empty' "$escrow" 2>/dev/null)
    ok "escrow present ($(stat -c %s "$escrow") bytes, written $(stat -c %y "$escrow"))"
    [[ "$esc_pioneer" == "$PIONEER" ]] && ok "it belongs to this pioneer ($esc_pioneer)" \
        || bad "the escrow belongs to '$esc_pioneer' but this node is '$PIONEER' -- recover_enclave_after_cpu_move.sh refuses this"
    [[ -n "$ESC_SS" ]] && ok "wrapped to SS interval key $ESC_SS" \
        || bad "the escrow names no SS interval key -- it cannot be opened"
    mode=$(stat -c %a "$escrow")
    [[ "$mode" == "600" ]] && ok "mode 600" || warn "mode $mode on the escrow (expected 600)"
    # Staleness is a real failure mode, not pedantry: the escrow is refreshed after sealed writes and
    # on an SS key change, so one much older than the params it mirrors means refreshes are failing.
    if (( ${#params} )); then
        age=$(( $(stat -c %Y "$params[1]") - $(stat -c %Y "$escrow") ))
        (( age > 86400 )) \
            && warn "the escrow is $(( age / 86400 ))d older than the params file -- grep the log (check 10) for a failing re-write" \
            || ok "escrow is current against the params file"
    fi
else
    bad "NO ESCROW at $escrow"
    print -r -- "        Without it this pioneer's enclave key cannot be recovered after a CPU move:"
    print -r -- "        it must be retired and re-joined as a NEW pioneer, and everything clients"
    print -r -- "        encrypted to its old enclave key is lost.  See check 10 for the reason the"
    print -r -- "        enclave gives; the usual one is that no SS key yet has owners besides this node."
fi

# ---------------------------------------------------------------------------------------------
hdr "6. is the escrow the one the CHAIN agrees with?"
# ---------------------------------------------------------------------------------------------
# restoreFromEscrow checks both of these against the chain BEFORE it asks any peer for a share, and
# refuses on a mismatch.  Checking now costs two queries and turns a recovery-day refusal into
# something you can still fix.
# ONE QUERY FOR THE WHOLE TABLE.  Every lookup below reads this; querying per owner meant 2N calls
# for a table that cannot change during a preflight.
IPK=$(q list-interval-public-key-id --limit 5000)
ipk_field() { print -r -- "$IPK" | jq -r --arg n "$1" --arg f "$2" '.intervalPublicKeyID[]? | select(.nodeID==$n and .nodeType=="pioneer") | .[$f]' 2>/dev/null | head -1 }

PWALLET=""
[[ -n "$PIONEER" ]] && PWALLET=$(ipk_field "$PIONEER" pubKID)
if [[ -z "$PWALLET" ]]; then
    warn "cannot read this pioneer's wallet id from the chain -- is $NODE reachable and the chain producing blocks?"
else
    ok "pioneer wallet id on chain: $PWALLET"
    chain_enc=$(q show-public-key "$PWALLET" enclave | jq -r '.publicKey.pubK // empty')
    if [[ -z "$chain_enc" ]]; then
        warn "the chain records no enclave key for $PWALLET"
    elif [[ -n "$ESC_PUBK" && "$chain_enc" == "$ESC_PUBK" ]]; then
        ok "the escrowed enclave key IS the one the chain records"
    elif [[ -n "$ESC_PUBK" ]]; then
        bad "the escrowed enclave key is NOT the one on chain -- the escrow is stale or another node's; the restore will refuse it"
    fi
    if [[ -n "$ESC_SS" ]]; then
        chain_ss=$(q show-public-key "$ESC_SS" transaction | jq -r '.publicKey.pubK // empty')
        [[ -n "$chain_ss" ]] && ok "the SS key the escrow names is on chain" \
                             || bad "the chain records no transaction key for SS key $ESC_SS -- the restore refuses an escrow it cannot match"
    fi
fi

# ---------------------------------------------------------------------------------------------
hdr "7. can the escrow be OPENED without this node? (the decisive check)"
# ---------------------------------------------------------------------------------------------
# Opening it takes a Shamir threshold of the SS key's owners, and THIS NODE'S OWN SHARE CANNOT COUNT:
# it is encrypted to the very key being recovered.  So the question is always "enough OTHERS".
if [[ -n "$ESC_SS" ]]; then
    owners=( ${(f)"$(q show-public-key "$ESC_SS" transaction | jq -r '.publicKey.shares[]?.pioneerID')"} )
    total=${#owners}
    others=0
    for o in $owners; do [[ "$o" != "$PIONEER" ]] && (( others++ )); done
    need=$(threshold $total)
    print -r -- "        owners: ${(j:, :)owners}"
    print -r -- "        $total owner(s), $others other than this node, threshold $need"
    if (( total == 0 )); then
        bad "the chain lists no owners for $ESC_SS"
    elif (( others >= need && others > 0 )); then
        ok "$others other owner(s) against a threshold of $need -- the escrow is openable without this node ($(( others - need )) spare)"
    else
        bad "only $others other owner(s), $need needed -- the escrow can be opened only by luck (an enclave happening to hold the key cached)"
        print -r -- "        FIX BEFORE THE MOVE: get more pioneers publishing addresses and let an SS"
        print -r -- "        rotation mint a key they own, then re-run this script and confirm the"
        print -r -- "        escrow moved to it."
    fi

    # Reachability, best effort.  Share gathering is an attested query to each owner's advertised
    # address; the authoritative test is the gather itself, which only happens during recovery.
    hdr "8. are those other owners reachable from here?"
    reach=0
    for o in $owners; do
        [[ "$o" == "$PIONEER" ]] && continue
        ip=$(ipk_field "$o" externalIPAddress)
        if [[ -z "$ip" || "$ip" == "null" ]]; then
            warn "$o advertises no address -- it cannot serve a share"
        elif tcp_open "$ip" 26657; then
            ok "$o at $ip:26657 reachable"; (( reach++ )); [[ -z "$SEED_IP" ]] && SEED_IP="$ip"
        else
            warn "$o at $ip:26657 NOT reachable from this box"
        fi
    done
    (( reach >= need )) && ok "$reach reachable other owner(s) against threshold $need" \
                        || bad "only $reach reachable other owner(s), $need needed -- they must be UP during the recovery window"
else
    hdr "8. are those other owners reachable from here?"
    warn "skipped: no SS key to check (see check 5)"
fi

# ---------------------------------------------------------------------------------------------
hdr "9. the validator key"
# ---------------------------------------------------------------------------------------------
# signer_enclave's loadKey prefers the sealed copy and falls back to the PLAINTEXT one, re-sealing it
# for the new CPU.  That fallback is the only reason a moved validator is not stranded -- and
# recover_enclave_after_cpu_move.sh hard-fails up front if the plaintext is missing.
plain="$QADENAHOME/config/priv_validator_key.json"
sealed="$QADENAHOME/enclave_config/priv_validator_key.json"

# THE NODE THAT ANSWERS /status IS NOT NECESSARILY THIS NODE.  validator_info identifies the
# RESPONDER, so with --node pointing at a peer -- the normal case during a recovery, when the local
# node will not start -- both the address and the voting power taken from it belonged to the PEER.
# That made this check FAIL on a perfectly good box (observed: the peer's A873419... against this
# node's 10C5104...) and made check 12 report the wrong node's stake.
#
# So validator_info is trusted ONLY on the loopback.  Otherwise this node's identity comes from its
# own key file, and everything else is looked up by that address in the chain's validator set.
_node_host="${${NODE#*://}%%:*}"
case "$_node_host" in
    127.0.0.1|localhost|0.0.0.0) _node_is_local=1 ;;
    *)                           _node_is_local=0 ;;
esac

VALS=$(rpc 'validators?per_page=200')
plain_addr=""
[[ -f "$plain" ]] && plain_addr=$(jq -r '.address // empty' "$plain" | tr 'a-f' 'A-F')

MY_ADDR="" ; addr_src=""
if (( _node_is_local )); then
    MY_ADDR=$(rpc status | jq -r '.result.validator_info.address // empty' | tr 'a-f' 'A-F')
    [[ -n "$MY_ADDR" ]] && addr_src="this node's own /status"
fi
if [[ -z "$MY_ADDR" && -n "$plain_addr" ]]; then
    MY_ADDR="$plain_addr"
    addr_src="config/priv_validator_key.json ($NODE is not this node, so /status cannot say)"
fi
[[ -n "$MY_ADDR" ]] && print -r -- "        validator address: $MY_ADDR  (from $addr_src)"

# Voting power BY ADDRESS, not from validator_info -- correct whoever answered the query.
vp=0
[[ -n "$MY_ADDR" ]] && vp=$(print -r -- "$VALS" \
    | jq -r --arg a "$MY_ADDR" '[.result.validators[]? | select((.address|ascii_upcase)==$a) | .voting_power|tonumber] | add // 0')
# IS THIS A VALIDATOR AT ALL?  It decides whether a missing plaintext key is fatal or irrelevant,
# and the obvious test is the wrong one: CometBFT writes a priv_validator_key.json on EVERY node at
# init, validator or not, so its presence proves nothing.  Two chain-side answers, both of which
# work with the local node down:
#
#   voting power > 0 for our address    bonded right now
#   departedHeight > 0 on our pioneer   it WAS one, and left the bonded set at that height
#
# The second matters because a jailed or unbonded validator has no voting power but still owns a
# consensus key the chain remembers -- calling that "not a validator" would wave through a missing
# plaintext key that strands it on the way back.
IS_VALIDATOR=0 ; val_src=""
if [[ "${vp:-0}" != "0" ]]; then
    IS_VALIDATOR=1 ; val_src="bonded now, voting power $vp"
else
    _dep=$(ipk_field "$PIONEER" departedHeight)
    if [[ -n "$_dep" && "$_dep" != "0" && "$_dep" != "null" ]]; then
        IS_VALIDATOR=1 ; val_src="not bonded now, but its validator left the set at height $_dep"
    fi
fi
# THIRD SIGNAL, and the only one that sees a validator which never bonded or has fully unbonded:
# the STAKING register.  A pioneer's registry pubKID and its validator operator address are the same
# 20 bytes in different bech32 clothing -- qadena1<data><csum> and qadenavaloper1<data><csum> share
# <data> exactly (the checksum differs because it covers the HRP, hence dropping the last 6 chars).
# So the valoper is DERIVED from the pubKID, not guessed.  See scripts/qadena_status.sh.
#
# Only asked when the cheaper two said no, so the common case costs nothing.
if (( ! IS_VALIDATOR )) && [[ "$PWALLET" == qadena1* ]]; then
    _d=${PWALLET#qadena1}; _d=${_d%??????}
    _stake=$("$qadenabin/qadenad" query staking validators --node "$NODE" --limit 1000 -o json 2>/dev/null \
        | jq -c --arg d "$_d" '[.validators[]? | select(.operator_address | startswith("qadenavaloper1"+$d))][0] // empty' 2>/dev/null)
    if [[ -n "$_stake" ]]; then
        _st=$(print -r -- "$_stake" | jq -r '.status // "?"')
        _jl=$(print -r -- "$_stake" | jq -r '.jailed // false')
        _op=$(print -r -- "$_stake" | jq -r '.operator_address // "?"')
        IS_VALIDATOR=1
        val_src="staking records $_op as $_st (jailed=$_jl)"
    fi
fi

if (( IS_VALIDATOR )); then
    ok "this node IS a validator ($val_src)"
else
    print -r -- "        not a validator as far as the chain is concerned -- no voting power for this"
    print -r -- "        address, departedHeight ${_dep:-0}, and no staking entry for the valoper derived"
    print -r -- "        from its pubKID.  A missing plaintext key is then harmless."
fi

[[ -f "$sealed" ]] && ok "sealed validator key present (unreadable after the move -- expected)" \
                   || warn "no sealed validator key at $sealed"
if [[ -f "$plain" ]]; then
    ok "plaintext validator key present -- signer_enclave can re-seal for the new CPU"
    if (( _node_is_local )) && [[ -n "$plain_addr" && -n "$MY_ADDR" ]]; then
        # The strong check, and only possible against our own node: /status says who we validate as.
        [[ "$plain_addr" == "$MY_ADDR" ]] && ok "it is the key this node is validating with ($plain_addr)" \
            || bad "the plaintext key is $plain_addr but this node validates as $MY_ADDR -- the fallback would re-seal the WRONG key and the validator would stop signing"
    elif [[ -n "$plain_addr" ]]; then
        # The weaker one, which is all a remote query can honestly support: is this key a validator
        # on this chain at all?  It cannot prove the key is THIS box's -- only the box can say that.
        if print -r -- "$VALS" | jq -e --arg a "$plain_addr" \
               '[.result.validators[]? | select((.address|ascii_upcase)==$a)] | length > 0' > /dev/null 2>&1; then
            ok "the plaintext key ($plain_addr) is in the chain's validator set"
            print -r -- "        NOT verified as THIS node's: $NODE is a peer, and /status would answer"
            print -r -- "        with ITS identity.  To check strictly, re-run on the box with no --node"
            print -r -- "        once the node is up, or compare this address to your own records."
        else
            warn "the plaintext key ($plain_addr) is not in the chain's validator set -- expected if this node is not a validator, a problem if it is"
        fi
    fi
elif (( IS_VALIDATOR )); then
    bad "this node IS a validator ($val_src) and there is NO plaintext $plain -- recovery refuses to start without it; restore it from your offline backup FIRST.  No peer has this key"
else
    warn "no plaintext validator key, and the chain shows no validator for this node -- fine if it is not one"
fi

# ---------------------------------------------------------------------------------------------
hdr "10. what the enclave itself says about the escrow"
# ---------------------------------------------------------------------------------------------
# The enclave logs its own decision every time it reconsiders, and that decision is authoritative in
# a way nothing above is -- owner counts here come from the chain, but the writer uses its own view.
log="$QADENAHOME/logs/qadena.log"
if [[ -r "$log" ]]; then
    # NOT a bare grep for "escrow".  The distribution module logs `pool=protocolpool_escrow` every
    # block, which on a live node drowns the enclave's lines entirely -- observed on sgx1, where all
    # eight lines were community-pool noise.  Match the enclave's own wording instead.
    lines=$(grep -hE "escrow:|private-params escrow|cannot survive a CPU move" "$log" 2>/dev/null | tail -8)
    if [[ -n "$lines" ]]; then
        print -r -- "$lines" | sed 's/^/        /'
        print -r -- "$lines" | grep -q "NOT moving to SS interval key" \
            && warn "the enclave is declining to move the escrow -- the line above says why"
        print -r -- "$lines" | grep -q "cannot survive a CPU move" \
            && bad "the enclave states outright that this node cannot survive a CPU move"
    else
        warn "no 'escrow' lines in $log -- either the log rotated or this build never considered one"
    fi
else
    warn "cannot read $log"
fi

# ---------------------------------------------------------------------------------------------
hdr "11. will the move be CAUGHT before the enclaves try to unseal?"
# ---------------------------------------------------------------------------------------------
# run.sh calls check_sgx_platform.sh, which refuses (exit 3) when the platform fingerprint changed.
# Without a fingerprint source it only WARNS and continues -- the node then starts and dies deep
# inside the enclave with "message authentication failed", which names nothing.  CloudSigma is not
# Azure, so the Hyper-V signal does not exist here and this rests entirely on the Intel tool.
record="$QADENAHOME/config/sgx_platform.env"
if [[ -f "$record" ]]; then
    ok "platform recorded: $(sed -n 's/^QE_ID=//p' "$record" | tail -1 | cut -c1-24)...  ($(sed -n 's/^RECORDED=//p' "$record" | tail -1))"
else
    warn "no $record -- there is no baseline to compare against, so the guard cannot catch the move"
fi
if command -v PCKIDRetrievalTool > /dev/null 2>&1 || [[ -x /opt/intel/sgx-pck-id-retrieval-tool/PCKIDRetrievalTool ]]; then
    ok "PCKIDRetrievalTool present -- the guard can fingerprint this platform"
else
    warn "no PCKIDRetrievalTool, and no Azure Hyper-V signal on this host: the guard will warn and CONTINUE, so the move surfaces as an unseal failure instead of a clean refusal.  sudo apt install sgx-pck-id-retrieval-tool"
fi
[[ -r /var/lib/hyperv/.kvp_pool_3 ]] && ok "Azure Hyper-V host name available as a second signal"

# ---------------------------------------------------------------------------------------------
hdr "12. does the CHAIN stop while this box is down?"
# ---------------------------------------------------------------------------------------------
tot=$(print -r -- "$VALS" | jq -r '[.result.validators[]?.voting_power|tonumber] | add // 0')
if [[ "${tot:-0}" != "0" && "${vp:-0}" != "0" ]]; then
    pct=$(( 100.0 * vp / tot ))
    printf "        this node %s of %s voting power (%.1f%%)\n" "$vp" "$tot" "$pct"
    if (( pct > 33.34 )); then
        warn "$(printf 'at %.1f%% this box alone breaks the >2/3 quorum: the chain HALTS for the whole window and resumes when it is back' "$pct")"
    else
        ok "$(printf 'at %.1f%% the chain keeps committing without this node, as long as the others stay up' "$pct")"
    fi
else
    warn "cannot read voting power from $NODE"
fi
h=$(rpc status | jq -r '.result.sync_info.latest_block_height // empty')
bt=$(rpc status | jq -r '.result.sync_info.latest_block_time // empty')
[[ -n "$h" ]] && print -r -- "        height $h at $bt (compare that TIME to the wall clock -- catching_up lies)"

# ---------------------------------------------------------------------------------------------
hdr "13. off-box copies you want before the window"
# ---------------------------------------------------------------------------------------------
# Not a check of the box so much as of your backups: these are the files recovery cannot invent.
for f in "$escrow" "$plain" "$QADENAHOME/config/node_params.json" "$record"; do
    [[ -f "$f" ]] && print -r -- "        $f" || print -r -- "        (missing) $f"
done
print -r -- "        Copy those somewhere off this VM now.  The escrow is encrypted (it opens only"
print -r -- "        with a threshold of the SS key's owners), but the plaintext validator key is"
print -r -- "        NOT -- treat that copy as a secret."

# ---------------------------------------------------------------------------------------------
hdr "verdict"
# ---------------------------------------------------------------------------------------------
# The seed for the recovery command: the first owner check 8 already reached.  Probing them again
# here only repeated work and could disagree with what was printed above.
seed="$SEED_IP"
# TWO DIFFERENT VERDICTS, because check 2 decided which document this is.  Telling someone whose
# sealed state is already stranded that they are "READY" would be worse than saying nothing.
if (( ALREADY_MOVED )); then
    # check 2's own FAIL is in NFAIL; the blockers are whatever else failed.
    typeset -i blockers=$(( NFAIL - 1 ))
    if (( blockers <= 0 )); then
        print -r -- "  RECOVER NOW -- this box's sealed state belongs to another CPU, and every"
        print -r -- "  precondition for recovery is met ($NWARN warning(s)):"
        print -r -- ""
        print -r -- "      $qadenascripts/stop_qadena.sh"
        print -r -- "      $qadenascripts/recover_enclave_after_cpu_move.sh --seed tcp://${seed:-<healthy peer>}:26657"
        print -r -- ""
        print -r -- "  It moves ONLY the sealed params file aside (dated backup, nothing deleted),"
        print -r -- "  restores the enclave key from the escrow, and re-seals for this CPU.  No"
        print -r -- "  transaction is broadcast, so it works while the chain is halted.  The seed must"
        print -r -- "  run THIS node's enclave measurement and the SS key's other owners must be up."
    else
        print -r -- "  CANNOT RECOVER YET -- the sealed state belongs to another CPU AND $blockers other"
        print -r -- "  check(s) failed.  Fix those first: recover_enclave_after_cpu_move.sh refuses to"
        print -r -- "  start without the escrow and, for a validator, the plaintext validator key --"
        print -r -- "  and nothing it does can invent either one."
    fi
elif (( NFAIL == 0 )); then
    print -r -- "  READY -- $NWARN warning(s).  After the move, if the node does not come back:"
    print -r -- "      $qadenascripts/stop_qadena.sh"
    print -r -- "      $qadenascripts/recover_enclave_after_cpu_move.sh --seed tcp://${seed:-<healthy peer>}:26657"
    print -r -- "  That seed must be running THIS node's enclave measurement, and the SS key's other"
    print -r -- "  owners must be up while it runs.  No transaction is broadcast, so it works while"
    print -r -- "  the chain is halted."
else
    print -r -- "  NOT READY -- $NFAIL check(s) failed, $NWARN warning(s).  Fix them before the move;"
    print -r -- "  after it, the sealed state is gone and most of them can no longer be fixed."
fi
print -r -- ""
print -r -- "  One honest limit: this recovery path is validated on DEBUG enclaves (M1-M4)."
print -r -- "  Real SGX is untested.  Have a rebuild-and-rejoin plan as well."
if (( ALREADY_MOVED )); then
    (( NFAIL - 1 <= 0 )) && exit 4 || exit 1
fi
(( NFAIL == 0 )) && exit 0 || exit 1
