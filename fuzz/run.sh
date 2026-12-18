#!/usr/bin/env bash
# Run from the repository root on Linux x86_64.
# After OUTPUT, use --jobs N for batch size, then an optional runner prefix.
set -eu

fail() {
    printf 'fuzz: error: %s\n' "$2" >&2
    exit "$1"
}

if [[ ${1:-} == --worker ]]; then
    (( $# >= 5 )) || fail 2 'missing worker arguments; use the campaign syntax in --help'
    out=$2 remaining=$3 slice=$4; shift 4
    [[ $remaining =~ ^[1-9][0-9]{0,18}$ && $slice =~ ^[1-9][0-9]{0,3}$ ]] ||
        fail 2 'invalid worker duration; check the campaign arguments'
    for target; do
        case $target in
            json|inventory|packet|lifecycle|codec) ;;
            *) fail 2 'invalid worker target; see --help' ;;
        esac
    done
    pids=()
    for target; do
        dest="$out/$target"
        cargo +nightly-2026-11-15 fuzz run "$target" "$dest/corpus" -- \
            -max_len=65536 -rss_limit_mb=1536 -timeout=15 \
            "-max_total_time=$slice" "-artifact_prefix=$dest/artifacts/" > "$dest/$remaining.log" 2>&1 &
        pids+=("$!")
    done
    worker_status=0
    for pid in "${pids[@]}"; do
        status=0
        wait "$pid" || status=$?
        printf '%s\n' "$status" > "$out/$1/.session-status" || worker_status=1
        shift
    done
    exit "$worker_status"
fi

if [[ ${1:-} == --help ]]; then
    cat <<'EOF'
Usage: bash fuzz/run.sh TARGET|all SECONDS OUTPUT [--jobs N] [--] [RUNNER PREFIX ...]

Run at most N targets per session (default 1). The runner prefix wraps the
whole session, not each target. Budget at least N x 1,536 MiB plus a
512 MiB margin for the batch, and at least 8 GiB for the build.
EOF
    exit 0
fi

[[ -n ${1:-} && -n ${2:-} && -n ${3:-} ]] || fail 1 'supply TARGET, SECONDS and a fresh OUTPUT; see --help'
target=$1
seconds=$2
out=$3
shift 3
jobs=1
if [[ ${1:-} == --jobs ]]; then
    jobs=${2:-}
    [[ -n $jobs ]] || fail 1 'supply a positive job count after --jobs'
    shift 2
fi
if [[ ${1:-} == -- ]]; then shift; fi
for field in seconds jobs; do
    count=${!field}
    if ! [[ $count =~ ^[1-9][0-9]{0,18}$ && $((count)) == "$count" ]]; then
        fail 2 "set $field to an integer from 1 through 9223372036854775807"
    fi
done

targets=(json inventory packet lifecycle codec)
if [[ $target != all ]]; then
    case $target in
        json|inventory|packet|lifecycle|codec) targets=("$target") ;;
        *) fail 2 'unknown target; choose json, inventory, packet, lifecycle, codec or all' ;;
    esac
fi
mkdir -- "$out" 2>/dev/null || fail 1 'cannot create OUTPUT; choose a fresh directory under a writable parent'
out=$(cd -- "$out" 2>/dev/null && pwd) || fail 1 'cannot enter OUTPUT; check directory permissions'
script=$(realpath -- "${BASH_SOURCE[0]}")
width=$((jobs < ${#targets[@]} ? jobs : ${#targets[@]}))
campaign_status=0

for ((i = 0; i < ${#targets[@]}; i += width)); do
    active=("${targets[@]:i:width}")
    for target in "${active[@]}"; do
        dest="$out/$target"
        {
            mkdir -p "$dest/artifacts" &&
            cp -R "fuzz/corpus/$target" "$dest/corpus" &&
            (cd "$dest/corpus" && sha256sum -- *) > "$dest/initial.sha256"
        } 2>/dev/null || fail 1 "cannot prepare $target; check fuzz/corpus/$target and OUTPUT permissions and space"
    done

    remaining=$seconds
    while (( remaining > 0 && ${#active[@]} > 0 )); do
        slice=$((remaining < 1200 ? remaining : 1200))
        batch_status=0
        "$@" bash "$script" --worker "$out" "$remaining" "$slice" "${active[@]}" || batch_status=$?
        next=()
        for target in "${active[@]}"; do
            dest="$out/$target"
            log="$dest/$remaining.log"
            status=$batch_status
            if [[ -f $dest/.session-status ]]; then
                read -r session_status < "$dest/.session-status"
                rm -- "$dest/.session-status"
                if (( status == 0 )); then status=$session_status; fi
            elif (( status == 0 )); then
                status=1
            fi
            (cd "$dest/corpus" && sha256sum -- *) 2>/dev/null > "$dest/final.sha256" ||
                fail 1 "cannot save $target corpus hashes; check OUTPUT permissions and space"
            completed=$((seconds - remaining))
            reason="runner or session failed"
            if (( status == 0 )); then
                line=$(grep -m1 -oE '^Done [1-9][0-9]{0,19} runs in (0|[1-9][0-9]{0,17}) second(s|\(s\))?' "$log" 2>/dev/null) || line=
                read -r _ _ _ _ elapsed _ <<< "$line"
                if [[ -n $line ]] && (( elapsed >= slice )); then
                    completed=$((completed + slice))
                else
                    status=1
                    reason="missing or short completion record for a $slice-second session"
                fi
            fi
            if (( status != 0 )); then
                result=incomplete
                printf 'fuzz: error: %s incomplete after %s of %s requested seconds (status %s): %s; inspect OUTPUT/%s/%s.log and the runner status\n' \
                    "$target" "$completed" "$seconds" "$status" "$reason" "$target" "$remaining" >&2
                if (( campaign_status == 0 )); then campaign_status=$status; fi
            elif (( remaining == slice )); then
                result=complete
            else
                next+=("$target")
                continue
            fi
            printf '{"target":"%s","jobs":%s,"requested_seconds":%s,"completed_seconds":%s,"status":"%s","exit_status":%s}\n' \
                "$target" "$jobs" "$seconds" "$completed" "$result" "$status" 2>/dev/null > "$dest/result.json" ||
                fail 1 "cannot save $target result.json; check OUTPUT permissions and space"
            if [[ $result == complete ]]; then
                printf '%s: completed %s requested seconds\n' "$target" "$completed" >&2
            fi
        done
        active=("${next[@]}")
        remaining=$((remaining - slice))
    done
done
exit "$campaign_status"
