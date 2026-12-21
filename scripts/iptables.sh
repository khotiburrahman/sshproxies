#!/bin/sh

CONF="${CONF:-/etc/sshproxies/config.json}"
ACTION="${1:-start}"

# ---------- Argumen opsional dari Go manager ----------
ARG_REDIR="$2"
ARG_DNS="$3"
ARG_IFACE="$4"
ARG_SSH="$5"
ARG_PROXY="$6"
ARG_BYPASS="$7"
ARG_BLOCKED="$8"

# ---------- Defaults (fallback bila config tak terbaca) ----------
REDIR_PORT=1080
DNS_PORT=5353
LAN_IFACE="br-lan"
SSH_IP=""
PROXY_IP=""
BYPASS_IPS=""
BLOCKED_IPS=""
FWMARK="0x162"

NAT_CHAIN="SSHPROXIES"
OUT_CHAIN="SSHPROXIES_OUT"
BLOCK_CHAIN="SSHPROXIES_BLOCK"

log() { echo "[iptables] $*" >&2; }

# =========================================================
# Loader config.json
# =========================================================
load_config() {
    [ -f "$CONF" ] || { log "config $CONF tidak ditemukan"; return 1; }
    command -v jsonfilter >/dev/null 2>&1 || return 0

    local val active idx id
    val=$(jsonfilter -i "$CONF" -e '@.redir_port'    2>/dev/null); [ -n "$val" ] && REDIR_PORT="$val"
    val=$(jsonfilter -i "$CONF" -e '@.dns_port'      2>/dev/null); [ -n "$val" ] && DNS_PORT="$val"
    val=$(jsonfilter -i "$CONF" -e '@.lan_interface' 2>/dev/null); [ -n "$val" ] && LAN_IFACE="$val"

    active=$(jsonfilter -i "$CONF" -e '@.active_profile' 2>/dev/null)
    if [ -n "$active" ]; then
        idx=0
        for id in $(jsonfilter -i "$CONF" -e '@.profiles[*].id' 2>/dev/null); do
            if [ "$id" = "$active" ]; then
                val=$(jsonfilter -i "$CONF" -e "@.profiles[$idx].ssh_host"   2>/dev/null); [ -n "$val" ] && SSH_IP="$val"
                val=$(jsonfilter -i "$CONF" -e "@.profiles[$idx].proxy_host" 2>/dev/null); [ -n "$val" ] && PROXY_IP="$val"
                break
            fi
            idx=$((idx + 1))
        done
    fi

    BYPASS_IPS=$(jsonfilter -i "$CONF" -e '@.bypass_ips[*]' 2>/dev/null | tr '\n' ',' | sed 's/,$//')

    # Ambil IP yang diblokir dari ip_rules[*].blocked == true (dan fallback argumen dari Go)
    BLOCKED_IPS=$(jsonfilter -i "$CONF" -e '@.ip_rules[@.blocked=true].ip' 2>/dev/null | tr '\n' ',' | sed 's/,$//')
    if [ -z "$BLOCKED_IPS" ]; then
        BLOCKED_IPS=$(jsonfilter -i "$CONF" -e '@.blocked_ips[*]' 2>/dev/null | tr '\n' ',' | sed 's/,$//')
    fi

    [ -n "$ARG_REDIR" ]   && REDIR_PORT="$ARG_REDIR"
    [ -n "$ARG_DNS" ]     && DNS_PORT="$ARG_DNS"
    [ -n "$ARG_IFACE" ]   && LAN_IFACE="$ARG_IFACE"
    [ -n "$ARG_SSH" ]     && SSH_IP="$ARG_SSH"
    [ -n "$ARG_PROXY" ]   && PROXY_IP="$ARG_PROXY"
    [ -n "$ARG_BYPASS" ]  && BYPASS_IPS="$ARG_BYPASS"
    [ -n "$ARG_BLOCKED" ] && BLOCKED_IPS="$ARG_BLOCKED"

    log "redir=$REDIR_PORT dns=$DNS_PORT iface=$LAN_IFACE ssh=$SSH_IP proxy=$PROXY_IP bypass=[$BYPASS_IPS] block=[$BLOCKED_IPS]"
}

# =========================================================
# Sanity check DNS port
# =========================================================
dns_forwarder_ready() {
    netstat -ulnp 2>/dev/null | grep -q ":$DNS_PORT .*sshproxies"
}

dns_port_conflict() {
    netstat -ulnp 2>/dev/null | grep -q ":$DNS_PORT " && ! dns_forwarder_ready
}

# =========================================================
# Cleanup helpers
# =========================================================
clean_jump_rules() {
    local table="$1" parent="$2" target="$3" rule
    while iptables -t "$table" -S "$parent" 2>/dev/null | grep -q -- "-j $target\$"; do
        rule=$(iptables -t "$table" -S "$parent" 2>/dev/null | grep -- "-j $target\$" | head -n 1 | sed 's/^-A /-D /')
        [ -z "$rule" ] && break
        iptables -t "$table" $rule 2>/dev/null || break
    done
}

stop_nat_rules() {
    clean_jump_rules nat PREROUTING "$NAT_CHAIN"
    clean_jump_rules nat OUTPUT     "$OUT_CHAIN"
    clean_jump_rules nat OUTPUT     "$NAT_CHAIN"     # legacy cleanup
    local c
    for c in "$NAT_CHAIN" "$OUT_CHAIN"; do
        iptables -t nat -F "$c" 2>/dev/null
        iptables -t nat -X "$c" 2>/dev/null
    done
}

stop_block_rules() {
    clean_jump_rules filter FORWARD "$BLOCK_CHAIN"
    clean_jump_rules filter INPUT   "$BLOCK_CHAIN"
    iptables -F "$BLOCK_CHAIN" 2>/dev/null
    iptables -X "$BLOCK_CHAIN" 2>/dev/null
}

# =========================================================
# Block klien tertentu + hapus koneksi aktif (conntrack)
# =========================================================
apply_block_rules() {
    stop_block_rules
    [ -z "$BLOCKED_IPS" ] && return 0

    iptables -N "$BLOCK_CHAIN" 2>/dev/null || iptables -F "$BLOCK_CHAIN"

    local has_ip=0 old_ifs ip
    old_ifs="$IFS"; IFS=','
    for ip in $BLOCKED_IPS; do
        ip=$(echo "$ip" | tr -d ' ')
        if [ -n "$ip" ]; then
            iptables -A "$BLOCK_CHAIN" -s "$ip" -j DROP
            iptables -A "$BLOCK_CHAIN" -d "$ip" -j DROP
            if command -v conntrack >/dev/null 2>&1; then
                conntrack -D -s "$ip" >/dev/null 2>&1 || true
                conntrack -D -d "$ip" >/dev/null 2>&1 || true
            fi
            has_ip=1
        fi
    done
    IFS="$old_ifs"

    [ "$has_ip" -eq 0 ] && { iptables -X "$BLOCK_CHAIN" 2>/dev/null; return 0; }

    iptables -I FORWARD 1 -i "$LAN_IFACE" -j "$BLOCK_CHAIN"
    iptables -I INPUT 1 -i "$LAN_IFACE" -p udp --dport 53 -j "$BLOCK_CHAIN"
    iptables -I INPUT 1 -i "$LAN_IFACE" -p tcp --dport 53 -j "$BLOCK_CHAIN"
    iptables -I INPUT 1 -i "$LAN_IFACE" -p tcp --dport "$REDIR_PORT" -j "$BLOCK_CHAIN"
    iptables -I INPUT 1 -i "$LAN_IFACE" -p udp --dport "$DNS_PORT" -j "$BLOCK_CHAIN"
}

# =========================================================
# NAT rules utama
# =========================================================
start_nat_rules() {
    stop_nat_rules

    # ---- Cek kesiapan DNS forwarder ----
    local dns_ok=1
    if dns_forwarder_ready; then
        log "DNS forwarder siap di :$DNS_PORT"
    elif dns_port_conflict; then
        dns_ok=0
        log "WARNING: port $DNS_PORT BENTROK dengan proses lain"
        log "WARNING: DNS redirect DINONAKTIFKAN — klien pakai dnsmasq (WAN langsung)"
        log "WARNING: ubah \"dns_port\" di $CONF ke port bebas (mis. 5453) agar DoH/blocklist aktif"
    else
        log "sshproxies belum listen di :$DNS_PORT — redirect tetap dipasang (menunggu forwarder siap)"
    fi

    # ---- Conntrack flush untuk server SSH & proxy remote ----
    if command -v conntrack >/dev/null 2>&1; then
        [ -n "$SSH_IP" ]   && conntrack -D -d "$SSH_IP"   >/dev/null 2>&1 || true
        [ -n "$PROXY_IP" ] && conntrack -D -d "$PROXY_IP" >/dev/null 2>&1 || true
    fi

    # ---- Chain utama ----
    iptables -t nat -N "$NAT_CHAIN" 2>/dev/null || iptables -t nat -F "$NAT_CHAIN"

    iptables -t nat -A "$NAT_CHAIN" -m mark --mark "$FWMARK" -j RETURN 2>/dev/null
    [ -n "$SSH_IP" ]   && iptables -t nat -A "$NAT_CHAIN" -d "$SSH_IP"   -j RETURN
    [ -n "$PROXY_IP" ] && iptables -t nat -A "$NAT_CHAIN" -d "$PROXY_IP" -j RETURN
    iptables -t nat -A "$NAT_CHAIN" -d 127.0.0.0/8 -j RETURN

    if [ -n "$BYPASS_IPS" ]; then
        local old_ifs ip
        old_ifs="$IFS"; IFS=','
        for ip in $BYPASS_IPS; do
            ip=$(echo "$ip" | tr -d ' ')
            [ -n "$ip" ] && iptables -t nat -A "$NAT_CHAIN" -s "$ip" -j RETURN
        done
        IFS="$old_ifs"
    fi

    # DNS redirect — hanya jika forwarder aman
    if [ "$dns_ok" -eq 1 ]; then
        iptables -t nat -A "$NAT_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
        iptables -t nat -A "$NAT_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    fi

    # Bypass LAN / multicast (trafik non-DNS)
    for net in 0.0.0.0/8 10.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
        iptables -t nat -A "$NAT_CHAIN" -d "$net" -j RETURN
    done

    # TCP → transparent proxy
    iptables -t nat -A "$NAT_CHAIN" -p tcp -j REDIRECT --to-ports "$REDIR_PORT"

    # ---- PREROUTING: trafik klien LAN ----
    iptables -t nat -A PREROUTING -i "$LAN_IFACE" -j "$NAT_CHAIN"

    # ---- OUTPUT: trafik router sendiri ----
    # Sub-chain dengan exclusion DNS/NTP/loopback/mark agar router tidak ikut mati bila sshproxies down
    iptables -t nat -N "$OUT_CHAIN" 2>/dev/null || iptables -t nat -F "$OUT_CHAIN"

    iptables -t nat -A "$OUT_CHAIN" -o lo             -j RETURN    # loopback
    iptables -t nat -A "$OUT_CHAIN" -o "$LAN_IFACE"   -j RETURN    # trafik ke LAN
    iptables -t nat -A "$OUT_CHAIN" -p udp --dport 53  -j RETURN    # DNS dnsmasq → WAN langsung
    iptables -t nat -A "$OUT_CHAIN" -p tcp --dport 53  -j RETURN    # DNS dnsmasq TCP → WAN
    iptables -t nat -A "$OUT_CHAIN" -p udp --dport 123 -j RETURN    # NTP router → WAN langsung
    iptables -t nat -A "$OUT_CHAIN" -m mark --mark "$FWMARK" -j RETURN 2>/dev/null  # socket sshproxies
    iptables -t nat -A "$OUT_CHAIN" -j "$NAT_CHAIN"                 # sisanya → proxy

    iptables -t nat -A OUTPUT -j "$OUT_CHAIN"
}

# =========================================================
# Entry point
# =========================================================
case "$ACTION" in
    start|restart)
        load_config
        start_nat_rules
        apply_block_rules
        ;;
    stop)
        load_config
        stop_nat_rules
        stop_block_rules
        ;;
    block)
        load_config
        apply_block_rules
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|block}"
        exit 1
        ;;
esac
