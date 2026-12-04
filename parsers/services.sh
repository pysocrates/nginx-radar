#!/usr/bin/env bash

build_service_snapshot_command() {
    local unit

    printf '%s\n' "printf '__SECTION__:SERVICES\\n';"
    printf 'for unit in'
    for unit in "${SERVICE_UNITS[@]}"; do
        printf ' %s' "$(quote_remote_arg "$unit")"
    done
    printf ' ; do\n'
    cat <<'REMOTE'
    state=$(systemctl show -p LoadState -p ActiveState -- "$unit" 2>/dev/null | awk -F= '
        $1 == "LoadState" && $2 != "loaded" { load = $2 }
        $1 == "ActiveState" { active = $2 }
        END { print (load != "" ? load : active) }
    ')
    printf '%s\t%s\n' "$unit" "${state:-unavailable}"
done;
REMOTE
}

build_database_snapshot_command() {
    printf '%s\n' "printf '__SECTION__:DATABASE\\n'; ("
    printf 'set --'
    if [[ -n "$DB_DEFAULTS_FILE" ]]; then
        printf ' %s' "$(quote_remote_arg "--defaults-file=$DB_DEFAULTS_FILE")"
    fi
    printf '\n'
    cat <<'REMOTE'
client=$(command -v mariadb || command -v mysql)
if [ -z "$client" ]; then
    printf 'status\tno-client\n'
elif metrics=$(timeout -k 2s 8s "$client" "$@" --connect-timeout=5 --batch --skip-column-names \
    --execute "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected', 'Threads_running', 'Slow_queries', 'Aborted_connects', 'Uptime')" </dev/null 2>/dev/null); then
    printf 'status\tok\n%s\n' "$metrics"
else
    printf 'status\tquery-failed\n'
fi
);
REMOTE
}

parse_service_snapshot_line() {
    local unit state extra

    IFS=$'\t' read -r unit state extra <<<"$1"
    if [[ "$unit" =~ ^[a-zA-Z0-9_.@:-]+$ && "$state" =~ ^[a-z-]+$ && -z "$extra" ]]; then
        service_states["$unit"]="$state"
    fi
}

parse_database_snapshot_line() {
    local key value extra

    IFS=$'\t' read -r key value extra <<<"$1"
    [[ -z "$extra" ]] || return
    case "$key:$value" in
        status:ok|status:no-client|status:query-failed)
            database_metrics[status]="$value"
            ;;
        Threads_connected:*|Threads_running:*|Slow_queries:*|Aborted_connects:*|Uptime:*)
            if [[ "$value" =~ ^[0-9]+$ ]]; then
                database_metrics["$key"]="$value"
            fi
            ;;
    esac
}

build_services_section() {
    local out_name="$1"
    declare -n out="$out_name"
    local unit missing_state="waiting for data"
    local -a units=("${SERVICE_UNITS[@]}")

    if (( ${#units[@]} == 0 && ${#service_states[@]} > 0 )); then
        mapfile -t units < <(printf '%s\n' "${!service_states[@]}" | LC_ALL=C sort)
    fi
    if (( ${#units[@]} == 0 && ENABLE_DB_METRICS != 1 && ${#database_metrics[@]} == 0 )); then
        return
    fi

    if [[ "$SNAPSHOT_LAST_APPLIED" != never ]]; then
        missing_state="unavailable"
    fi

    out=("Services")
    for unit in "${units[@]}"; do
        out+=("$unit: ${service_states[$unit]:-$missing_state}")
    done

    if (( ENABLE_DB_METRICS == 1 || ${#database_metrics[@]} > 0 )); then
        case "${database_metrics[status]:-}" in
            ok)
                out+=(
                    "Database: reachable"
                    "Connections: ${database_metrics[Threads_connected]:-n/a} connected, ${database_metrics[Threads_running]:-n/a} running"
                    "Slow queries: ${database_metrics[Slow_queries]:-n/a} | Aborted connects: ${database_metrics[Aborted_connects]:-n/a}"
                    "Database uptime (s): ${database_metrics[Uptime]:-n/a}"
                )
                ;;
            no-client) out+=("Database: mariadb or mysql client required") ;;
            query-failed) out+=("Database: query failed (login or connection)") ;;
            *) out+=("Database: $missing_state") ;;
        esac
    fi
}
