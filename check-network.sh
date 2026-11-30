#!/bin/bash
set -u -o pipefail
export LC_ALL=C
umask 077

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" || $# -gt 1 ]]; then
    printf 'Usage: /bin/bash check-network.sh [label]\n'
    exit 0
fi

scratch="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/domainguard-check.XXXXXX")" || exit 1
trap '/bin/rm -f -- "$scratch"/[1-8] "$scratch"/ipinfo-[46].json; /bin/rmdir -- "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

route_interface() {
    local flag="$1" address="$2"
    [[ -n "$address" ]] || return 0
    /sbin/route -n get "$flag" "$address" 2>/dev/null |
        /usr/bin/awk '$1 == "interface:" { print $2 }'
}

probe() {
    local family="$1" host="$2" flag rr output rc=0 http peer interface country addresses address
    local body=/dev/null url_path=/
    if [[ "$family" == 4 ]]; then
        flag=-inet
        rr=A
    else
        flag=-inet6
        rr=AAAA
    fi
    if [[ "$host" == ipinfo.io || "$host" == v6.ipinfo.io ]]; then
        body="$scratch/ipinfo-$family.json"
        url_path=/json
    fi

    output="$(/usr/bin/curl -q "-$family" --noproxy '*' --proto '=https' \
        --connect-timeout 5 --max-time 8 --silent --output "$body" \
        --write-out '%{http_code}|%{remote_ip}' "https://$host$url_path")" || rc=$?
    IFS='|' read -r http peer <<<"$output"
    interface="$(route_interface "$flag" "${peer:-}")" || interface=
    printf 'IPv%s %-22s HTTP=%s curl=%s' "$family" "$host" "${http:-000}" "$rc"
    if [[ -n "${interface:-}" ]]; then printf ' interface=%s' "$interface"; fi

    if [[ "$body" != /dev/null ]]; then
        country=
        if [[ "$rc" == 0 && "$http" == 200 ]]; then
            country="$(/usr/bin/plutil -extract country raw -expect string -o - "$body" 2>/dev/null)" || country=
        fi
        if [[ "$country" =~ ^[A-Z]{2}$ ]]; then
            printf ' country=%s' "$country"
        else
            printf ' country=unavailable'
        fi
    elif [[ -n "${peer:-}" ]]; then
        printf ' destination=%s' "$peer"
    fi
    printf '\n'

    if [[ "$body" == /dev/null && -z "${peer:-}" && "$host" != example.com ]]; then
        addresses="$(/usr/bin/dig +time=2 +tries=1 +short "$host." "$rr" 2>/dev/null |
            /usr/bin/awk -v family="$family" '
                family == 4 && /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print }
                family == 6 && /^[[:xdigit:]:]+$/ && /:/ { print }
            ' | /usr/bin/sort -u | /usr/bin/awk 'NR <= 4')" || addresses=
        if [[ -z "$addresses" ]]; then
            printf '  DNS for this family: unavailable\n'
        else
            while IFS= read -r address; do
                interface="$(route_interface "$flag" "$address")" || interface=
                printf '  DNS candidate %s interface=%s\n' "$address" "${interface:-unknown}"
            done <<<"$addresses"
        fi
    fi
}

printf 'DomainGuard network check\n'
printf 'Label: %s\n' "${1:-unlabelled}"
printf 'Time: %s\n' "$(/bin/date '+%Y-%m-%d %H:%M:%S %z')"
app=/Applications/DomainGuard.app
version="$(/usr/bin/plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist" 2>/dev/null)" || version=
printf 'Installed app build: %s\n' "${version:-not found}"
extension="$(/usr/bin/systemextensionsctl list 2>/dev/null |
    /usr/bin/awk '$0 ~ /com\.posiflora\.DomainGuard\.Filter/ { print }')" || extension=
printf 'System extension: %s\n' "${extension:-not listed or unavailable}"
printf '\n'

# Run checks concurrently and print them in a stable order.
probe 4 ipinfo.io >"$scratch/1" &
probe 6 v6.ipinfo.io >"$scratch/2" &
probe 4 api.anthropic.com >"$scratch/3" &
probe 6 api.anthropic.com >"$scratch/4" &
probe 4 claude.ai >"$scratch/5" &
probe 6 claude.ai >"$scratch/6" &
probe 4 example.com >"$scratch/7" &
probe 6 example.com >"$scratch/8" &
wait
/bin/cat "$scratch"/[1-8]
printf '\nHTTP 403/404 means a server responded. HTTP 000: curl=6 DNS, 7 connection, 28 timeout, 35 TLS.\n'
