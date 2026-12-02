#!/bin/sh

ACTION="$1"
REDIR_PORT="$2"
DNS_PORT="$3"
LAN_IFACE="${4:-br-lan}"
SSH_IP="$5"
PROXY_IP="$6"
BYPASS_IPS="$7"

CHAIN="SSHPROXIES"

stop_rules() {
    iptables -t nat -D PREROUTING -i "$LAN_IFACE" -j "$CHAIN" 2>/dev/null
    iptables -t nat -D OUTPUT -j "$CHAIN" 2>/dev/null
    iptables -t nat -F "$CHAIN" 2>/dev/null
    iptables -t nat -X "$CHAIN" 2>/dev/null
}

start_rules() {
    stop_rules

    iptables -t nat -N "$CHAIN"

    # 1. Anti-looping: kecualikan IP Server SSH dan Remote Proxy
    [ -n "$SSH_IP" ] && iptables -t nat -A "$CHAIN" -d "$SSH_IP" -j RETURN
    [ -n "$PROXY_IP" ] && iptables -t nat -A "$CHAIN" -d "$PROXY_IP" -j RETURN

    # 2. Kecualikan jaringan lokal & multicast
    for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
        iptables -t nat -A "$CHAIN" -d "$net" -j RETURN
    done

    # 3. Kecualikan perangkat LAN dalam daftar bypass
    if [ -n "$BYPASS_IPS" ]; then
        OLD_IFS="$IFS"
        IFS=','
        for ip in $BYPASS_IPS; do
            [ -n "$ip" ] && iptables -t nat -A "$CHAIN" -s "$ip" -j RETURN
        done
        IFS="$OLD_IFS"
    fi

    # 4. Forward semua permintaan DNS port 53 LAN ke DNS Forwarder lokal
    iptables -t nat -A "$CHAIN" -i "$LAN_IFACE" -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
    iptables -t nat -A "$CHAIN" -i "$LAN_IFACE" -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"

    # 5. Redirect seluruh trafik TCP menuju Transparent Proxy
    iptables -t nat -A "$CHAIN" -p tcp -j REDIRECT --to-ports "$REDIR_PORT"

    # Terapkan pada trafik klien LAN dan trafik keluar router sendiri
    iptables -t nat -A PREROUTING -i "$LAN_IFACE" -j "$CHAIN"
    iptables -t nat -A OUTPUT -p tcp -j "$CHAIN"
}

case "$ACTION" in
    start)
        start_rules
        ;;
    stop)
        stop_rules
        ;;
    *)
        echo "Usage: $0 {start|stop} [redir_port] [dns_port] [lan_iface] [ssh_ip] [proxy_ip] [bypass_ips]"
        exit 1
        ;;
esac
