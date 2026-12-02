#!/bin/sh

ACTION="$1"
REDIR_PORT="${2:-1081}"
DNS_PORT="${3:-5354}"
LAN_IFACE="${4:-br-lan}"
SSH_IP="$5"
PROXY_IP="$6"
BYPASS_IPS="$7"
BLOCKED_IPS="$8"

NAT_CHAIN="SSHPROXIES"
BLOCK_CHAIN="SSHPROXIES_BLOCK"
FWMARK="0x162"

clean_jump_rules() {
    TABLE="$1"
    PARENT="$2"
    TARGET="$3"
    while iptables -t "$TABLE" -S "$PARENT" 2>/dev/null | grep -q -- "-j $TARGET"; do
        RULE=$(iptables -t "$TABLE" -S "$PARENT" 2>/dev/null | grep -- "-j $TARGET" | head -n 1 | sed 's/^-A /-D /')
        [ -z "$RULE" ] && break
        iptables -t "$TABLE" $RULE 2>/dev/null || break
    done
}

stop_nat_rules() {
    clean_jump_rules nat PREROUTING "$NAT_CHAIN"
    clean_jump_rules nat OUTPUT "$NAT_CHAIN"
    iptables -t nat -F "$NAT_CHAIN" 2>/dev/null
    iptables -t nat -X "$NAT_CHAIN" 2>/dev/null
}

stop_block_rules() {
    clean_jump_rules filter FORWARD "$BLOCK_CHAIN"
    clean_jump_rules filter INPUT "$BLOCK_CHAIN"
    iptables -F "$BLOCK_CHAIN" 2>/dev/null
    iptables -X "$BLOCK_CHAIN" 2>/dev/null
}

apply_block_rules() {
    stop_block_rules

    [ -z "$BLOCKED_IPS" ] && return 0

    iptables -N "$BLOCK_CHAIN"

    HAS_IP=0
    OLD_IFS="$IFS"
    IFS=','
    for ip in $BLOCKED_IPS; do
        if [ -n "$ip" ]; then
            iptables -A "$BLOCK_CHAIN" -s "$ip" -j DROP
            iptables -A "$BLOCK_CHAIN" -d "$ip" -j DROP
            HAS_IP=1
        fi
    done
    IFS="$OLD_IFS"

    if [ "$HAS_IP" -eq 0 ]; then
        iptables -X "$BLOCK_CHAIN" 2>/dev/null
        return 0
    fi

    # Blokir seluruh akses internet (TCP/UDP/QUIC/ICMP) klien yang diblokir
    iptables -I FORWARD 1 -i "$LAN_IFACE" -j "$BLOCK_CHAIN"
    # Blokir akses DNS & Transparent Proxy pada router (Web UI tetap dapat diakses)
    iptables -I INPUT 1 -i "$LAN_IFACE" -p udp --dport 53 -j "$BLOCK_CHAIN"
    iptables -I INPUT 1 -i "$LAN_IFACE" -p tcp --dport 53 -j "$BLOCK_CHAIN"
    iptables -I INPUT 1 -i "$LAN_IFACE" -p tcp --dport "$REDIR_PORT" -j "$BLOCK_CHAIN"
    iptables -I INPUT 1 -i "$LAN_IFACE" -p udp --dport "$DNS_PORT" -j "$BLOCK_CHAIN"
}

start_nat_rules() {
    stop_nat_rules

    # Hapus sesi conntrack lama agar NAT memakai IP modem terbaru
    if command -v conntrack >/dev/null 2>&1; then
        [ -n "$SSH_IP" ] && conntrack -D -d "$SSH_IP" >/dev/null 2>&1 || true
        [ -n "$PROXY_IP" ] && conntrack -D -d "$PROXY_IP" >/dev/null 2>&1 || true
    fi

    iptables -t nat -N "$NAT_CHAIN"

    # 1. Anti-looping utama: kecualikan paket keluar milik proses sshproxies (SO_MARK 0x162)
    iptables -t nat -A "$NAT_CHAIN" -m mark --mark "$FWMARK" -j RETURN 2>/dev/null

    # 2. Anti-looping cadangan: kecualikan IP Server SSH dan Remote Proxy
    [ -n "$SSH_IP" ] && iptables -t nat -A "$NAT_CHAIN" -d "$SSH_IP" -j RETURN
    [ -n "$PROXY_IP" ] && iptables -t nat -A "$NAT_CHAIN" -d "$PROXY_IP" -j RETURN

    # 3. Kecualikan loopback agar dnsmasq lokal (127.0.0.1:53) menerima query internal
    iptables -t nat -A "$NAT_CHAIN" -d 127.0.0.0/8 -j RETURN

    # 4. Kecualikan perangkat LAN dalam daftar bypass
    if [ -n "$BYPASS_IPS" ]; then
        OLD_IFS="$IFS"
        IFS=','
        for ip in $BYPASS_IPS; do
            [ -n "$ip" ] && iptables -t nat -A "$NAT_CHAIN" -s "$ip" -j RETURN
        done
        IFS="$OLD_IFS"
    fi

    # 5. Redirect semua permintaan DNS port 53 (LAN & internal OpenWrt) ke DNS Forwarder lokal
    # Ditempatkan SEBELUM pengecualian 192.168.0.0/16 agar query DNS ke router/modem ikut diarahkan
    iptables -t nat -A "$NAT_CHAIN" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    iptables -t nat -A "$NAT_CHAIN" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"

    # 6. Kecualikan jaringan lokal & multicast untuk trafik non-DNS
    for net in 0.0.0.0/8 10.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
        iptables -t nat -A "$NAT_CHAIN" -d "$net" -j RETURN
    done

    # 7. Redirect seluruh trafik TCP menuju Transparent Proxy
    iptables -t nat -A "$NAT_CHAIN" -p tcp -j REDIRECT --to-ports "$REDIR_PORT"

    # Terapkan pada trafik klien LAN dan trafik keluar internal OpenWrt
    iptables -t nat -A PREROUTING -i "$LAN_IFACE" -j "$NAT_CHAIN"
    iptables -t nat -A OUTPUT -j "$NAT_CHAIN"
}

case "$ACTION" in
    start)
        start_nat_rules
        apply_block_rules
        ;;
    block)
        apply_block_rules
        ;;
    stop)
        stop_nat_rules
        stop_block_rules
        ;;
    *)
        echo "Usage: $0 {start|block|stop} [redir_port] [dns_port] [lan_iface] [ssh_ip] [proxy_ip] [bypass_ips] [blocked_ips]"
        exit 1
        ;;
esac
