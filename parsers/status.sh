#!/usr/bin/env bash

extract_response_fields() {
    local line="$1"
    declare -n status_out="$2" size_out="$3"
    local response_pattern='^[^"]*"([^"\\]|\\.)*"[[:space:]]+([0-9]{3})[[:space:]]+([0-9]+|-)([[:space:]]|$)'

    status_out=""
    size_out=""
    if [[ "$line" =~ $response_pattern ]]; then
        status_out="${BASH_REMATCH[2]}"
        size_out="${BASH_REMATCH[3]/-/0}"
    fi
}

record_status_hit() {
    local status="$1"
    local family

    [[ ! "$status" =~ ^[0-9]{3}$ ]] && return

    ((status_counts["$status"]++))
    family="${status:0:1}xx"
    ((status_families["$family"]++))
}
