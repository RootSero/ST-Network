#!/usr/bin/env bash

# ST Network - Network Security Toolkit
# Version ve basit yapılandırma

VERSION="1.1.0"
SCRIPT_NAME="$(basename "$0")"

# Varsayılan ayarlar (config ile override edilebilir)
DEFAULT_OUTPUT_DIR="$HOME/ST_Network_Outputs"
DEFAULT_SNMP_COMMUNITY="public"

OUTPUT_DIR="${OUTPUT_DIR:-$DEFAULT_OUTPUT_DIR}"
SNMP_COMMUNITY="${SNMP_COMMUNITY:-$DEFAULT_SNMP_COMMUNITY}"

# Config dosyası (varsa override eder)
for cfg in "./st_network.conf" "$HOME/.st_network.conf"; do
    [ -f "$cfg" ] && . "$cfg"
done

mkdir -p "$OUTPUT_DIR"

# Renkler
PURPLE="\e[35m"
RED="\e[31m"
GREEN="\e[32m"
YELLOW="\e[33m"
CYAN="\e[36m"
RESET="\e[0m"

log() {
    local level="$1"
    local msg="$2"
    local file="${3:-}"
    local line="[$(date +'%Y-%m-%d %H:%M:%S')] [$level] $msg"
    if [ -n "$file" ]; then
        echo "$line" | tee -a "$file"
    else
        echo "$line"
    fi
}

check_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo -e "${RED}[!] '$1' komutu bulunamadı. Gerekirse: apt install $1${RESET}"
        return 1
    fi
    return 0
}

banner() {
    clear
    echo -e "${PURPLE}"
    cat << "EOF"
███████╗████████╗
██╔════╝╚══██╔══╝
███████╗   ██║
╚════██║   ██║
███████║   ██║
╚══════╝   ╚═╝

ST NETWORK - Security Toolkit

EOF
    echo -e "${RESET}"
}

print_disclaimer() {
    echo -e "${YELLOW}[!] Bu araç yalnızca yetkili olduğunuz ağlarda kullanılmalıdır.${RESET}"
    echo -e "${YELLOW}[!] Yetkisiz tarama / saldırı hukuka aykırı olabilir ve sorumluluk size aittir.${RESET}"
    echo
}

pause() {
    echo
    read -rp "Devam etmek için ENTER'a bas... " _
}

timestamp() {
    date +"%Y%m%d_%H%M%S"
}

get_default_iface() {
    ip route 2>/dev/null | awk '/default/ {print $5; exit}'
}

get_default_gw() {
    ip route 2>/dev/null | awk '/default/ {print $3; exit}'
}

print_help() {
    cat <<EOF
$SCRIPT_NAME - ST Network Security Toolkit v$VERSION

Kullanım:
  $SCRIPT_NAME              Etkileşimli menü ile çalıştır
  $SCRIPT_NAME -h|--help    Bu yardımı göster
  $SCRIPT_NAME -v|--version Versiyon bilgisini göster

Çıktılar varsayılan olarak:
  $OUTPUT_DIR

Config:
  st_network.conf veya ~/.st_network.conf içinde
  OUTPUT_DIR, SNMP_COMMUNITY gibi değişkenleri override edebilirsiniz.
EOF
}

print_version() {
    echo "$SCRIPT_NAME v$VERSION"
}

# ==========================
# 1) ARP SPOOF / MITM TESPİT
# ==========================
arp_mitm_detect() {
    echo -e "${CYAN}[*] ARP Spoof / MITM Tespiti${RESET}"

    local gw
    gw=$(get_default_gw)
    if [ -z "$gw" ]; then
        read -rp "Gateway IP (ör: 192.168.1.1): " gw
    fi
    [ -z "$gw" ] && echo -e "${RED}[!] Gateway boş olamaz.${RESET}" && return

    echo -e "${YELLOW}[*] Gateway: $gw${RESET}"
    echo -e "${YELLOW}[*] Başlangıç MAC alınıyor...${RESET}"

    local base_mac
    base_mac=$(ip neigh show "$gw" 2>/dev/null | awk '/lladdr/ {print $5; exit}')
    if [ -z "$base_mac" ]; then
        echo -e "${YELLOW}[*] ARP tablosu boş, gateway'e ping atılıyor...${RESET}"
        ping -c 1 "$gw" >/dev/null 2>&1
        base_mac=$(ip neigh show "$gw" 2>/dev/null | awk '/lladdr/ {print $5; exit}')
    fi

    if [ -z "$base_mac" ]; then
        echo -e "${RED}[!] Gateway MAC alınamadı.${RESET}"
        return
    fi

    echo -e "${GREEN}[+] Başlangıç Gateway MAC: $base_mac${RESET}"
    echo -e "${YELLOW}[*] İzleme başlıyor. Çıkmak için CTRL+C.${RESET}"

    while true; do
        local cur_mac
        cur_mac=$(ip neigh show "$gw" 2>/dev/null | awk '/lladdr/ {print $5; exit}')
        if [ -n "$cur_mac" ] && [ "$cur_mac" != "$base_mac" ]; then
            echo -e "${RED}[!] UYARI: Gateway MAC değişti. Olası ARP spoof / MITM.${RESET}"
            echo -e "${RED}    Eski: $base_mac | Yeni: $cur_mac${RESET}"
        fi
        sleep 2
    done
}

# ======================================
# 2) TRAFİK ANOMALİ ANALİZİ (Mini IDS)
# ======================================
traffic_anomaly() {
    if ! check_command tcpdump; then return; fi

    echo -e "${CYAN}[*] Trafik Anomali Analizi (kısa capture)${RESET}"

    local iface
    iface=$(get_default_iface)
    read -rp "Arayüz (boş bırakılırsa $iface): " i
    [ -n "$i" ] && iface="$i"
    [ -z "$iface" ] && echo -e "${RED}[!] Arayüz bulunamadı.${RESET}" && return

    echo -e "${YELLOW}[*] $iface üzerinde 200 paketlik yakalama...${RESET}"

    local outfile="$OUTPUT_DIR/traffic_anomaly_$(timestamp).txt"

    tcpdump -i "$iface" -n -c 200 2>/dev/null | awk '
/ARP/ {arp++}
/ICMP/ {icmp++}
/SYN/ {syn++}
/DNS/ || /53/ {dns++}
{total++}
END {
    print "Toplam paket:", total
    print "ARP:", arp
    print "ICMP:", icmp
    print "SYN (TCP):", syn
    print "DNS tahmini:", dns
}' | tee "$outfile"

    echo -e "${GREEN}[✓] Analiz tamamlandı. Rapor: $outfile${RESET}"
}

# =======================
# 3) DHCP ROGUE TESPİT
# =======================
dhcp_rogue_detect() {
    if ! check_command nmap; then return; fi

    echo -e "${CYAN}[*] DHCP Rogue Server Tespiti${RESET}"

    local iface
    iface=$(get_default_iface)
    read -rp "Arayüz (boş bırakılırsa $iface): " i
    [ -n "$i" ] && iface="$i"
    [ -z "$iface" ] && echo -e "${RED}[!] Arayüz yok.${RESET}" && return

    echo -e "${YELLOW}[*] nmap broadcast-dhcp-discover çalıştırılıyor...${RESET}"
    local outfile="$OUTPUT_DIR/dhcp_rogue_$(timestamp).txt"

    sudo nmap --script broadcast-dhcp-discover -e "$iface" | tee "$outfile"

    local servers
    servers=$(grep -i "Server Identifier" "$outfile" | awk '{print $3}' | sort -u)

    echo
    echo -e "${CYAN}[*] Bulunan DHCP server IP'leri:${RESET}"
    if [ -z "$servers" ]; then
        echo -e "${YELLOW}Hiç DHCP cevabı alınamadı.${RESET}"
    else
        echo "$servers"
        local count
        count=$(echo "$servers" | wc -l)
        if [ "$count" -gt 1 ]; then
            echo -e "${RED}[!] Birden fazla DHCP server görünüyor. Olası rogue DHCP.${RESET}"
        else
            echo -e "${GREEN}[+] Tek DHCP server tespit edildi.${RESET}"
        fi
    fi
}

# ===========================
# 4) SNMP CİHAZ TARAMA
# ===========================
snmp_scan_devices() {
    if ! check_command snmpget; then return; fi

    echo -e "${CYAN}[*] SNMP Cihaz Tarama${RESET}"
    read -rp "Subnet (ör: 192.168.1.0/24): " subnet
    [ -z "$subnet" ] && echo -e "${RED}[!] Subnet boş olamaz.${RESET}" && return

    read -rp "SNMP community (boşsa varsayılan: $SNMP_COMMUNITY): " comm
    [ -z "$comm" ] && comm="$SNMP_COMMUNITY"

    local outfile="$OUTPUT_DIR/snmp_scan_$(echo "$subnet" | tr '/.' '_')_$(timestamp).csv"
    local tmplist="$OUTPUT_DIR/iplist_$(timestamp).txt"

    echo -e "${YELLOW}[*] Aktif IP listesi çıkarılıyor...${RESET}"

    if check_command fping; then
        fping -a -g "$subnet" 2>/dev/null | tee "$tmplist"
    elif check_command nmap; then
        nmap -sn "$subnet" -oG - 2>/dev/null | awk '/Up$/{print $2}' | tee "$tmplist"
    else
        echo -e "${RED}[!] fping ve nmap yok, IP listesi alınamadı.${RESET}"
        return
    fi

    echo -e "${YELLOW}[*] SNMP sysName/sysDescr sorgulanıyor...${RESET}"
    echo "IP,sysName,sysDescr" >"$outfile"

    while read -r ip; do
        [ -z "$ip" ] && continue
        local name descr
        name=$(snmpget -v2c -c "$comm" "$ip" 1.3.6.1.2.1.1.5.0 -Ovq 2>/dev/null)
        if [ -n "$name" ]; then
            descr=$(snmpget -v2c -c "$comm" "$ip" 1.3.6.1.2.1.1.1.0 -Ovq 2>/dev/null)
            echo -e "${GREEN}[+] $ip -> $name${RESET}"
            printf '"%s","%s","%s"\n' "$ip" "$name" "$descr" >>"$outfile"
        fi
    done <"$tmplist"

    echo -e "${GREEN}[✓] SNMP tarama tamamlandı. Dosya: $outfile${RESET}"
}

# ===========================
# 5) MAC–IP LİSTESİ (ARP)
# ===========================
mac_ip_list() {
    echo -e "${CYAN}[*] MAC–IP Listesi (ARP tablosu)${RESET}"

    local outfile="$OUTPUT_DIR/mac_ip_list_$(timestamp).csv"
    echo "IP,MAC,Interface" >"$outfile"

    ip neigh show 2>/dev/null | awk '
    /lladdr/ {
        ip=$1; mac=""; dev="";
        for(i=1;i<=NF;i++){
            if($i=="lladdr"){mac=$(i+1)}
            if($i=="dev"){dev=$(i+1)}
        }
        if(ip!="" && mac!="" && dev!=""){
            printf "%s,%s,%s\n", ip, mac, dev
        }
    }' | tee -a "$outfile"

    echo -e "${GREEN}[✓] MAC–IP listesi kaydedildi: $outfile${RESET}"
}

# ====================================
# 6) BRUTE-FORCE DENEME ANALİZİ
# ====================================
bruteforce_analysis() {
    local logfile="/var/log/auth.log"
    echo -e "${CYAN}[*] Brute-force Deneme Analizi (SSH vb.)${RESET}"

    if [ ! -f "$logfile" ]; then
        echo -e "${RED}[!] $logfile bulunamadı.${RESET}"
        return
    fi

    local outfile="$OUTPUT_DIR/bruteforce_$(timestamp).txt"
    echo -e "${YELLOW}[*] Failed password girişleri analiz ediliyor...${RESET}"

    {
        echo "=== IP Bazlı Failed Password (ilk 20) ==="
        grep "Failed password" "$logfile" 2>/dev/null | \
            awk '{for(i=1;i<=NF;i++){if($i=="from"){print $(i+1)}}}' | \
            sort | uniq -c | sort -nr | head -n 20
        echo
        echo "=== Kullanıcı Bazlı Failed Password (ilk 20) ==="
        grep "Failed password" "$logfile" 2>/dev/null | \
            awk '{for(i=1;i<=NF;i++){if($i=="for"){print $(i+1)}}}' | \
            sort | uniq -c | sort -nr | head -n 20
    } | tee "$outfile"

    echo -e "${GREEN}[✓] Analiz kaydedildi: $outfile${RESET}"
}

# ===================================
# 7) CANLI BANT GENİŞLİĞİ TAKİBİ
# ===================================
bandwidth_monitor() {
    echo -e "${CYAN}[*] Canlı Bant Genişliği Takibi${RESET}"

    local iface
    iface=$(get_default_iface)
    read -rp "Arayüz (boş bırakılırsa $iface): " i
    [ -n "$i" ] && iface="$i"
    [ -z "$iface" ] && echo -e "${RED}[!] Arayüz yok.${RESET}" && return

    local rx_file="/sys/class/net/$iface/statistics/rx_bytes"
    local tx_file="/sys/class/net/$iface/statistics/tx_bytes"

    if [ ! -f "$rx_file" ] || [ ! -f "$tx_file" ]; then
        echo -e "${RED}[!] $iface için istatistik dosyaları bulunamadı.${RESET}"
        return
    fi

    echo -e "${YELLOW}[*] $iface üzerinde izleme. Çıkmak için CTRL+C.${RESET}"

    local prev_rx prev_tx
    prev_rx=$(cat "$rx_file")
    prev_tx=$(cat "$tx_file")

    while true; do
        sleep 1
        local cur_rx cur_tx drx dtx rx_kbps tx_kbps
        cur_rx=$(cat "$rx_file")
        cur_tx=$(cat "$tx_file")
        drx=$((cur_rx - prev_rx))
        dtx=$((cur_tx - prev_tx))
        prev_rx=$cur_rx
        prev_tx=$cur_tx
        rx_kbps=$((drx * 8 / 1024))
        tx_kbps=$((dtx * 8 / 1024))
        echo -ne "\rRX: ${GREEN}${rx_kbps} kbps${RESET} | TX: ${CYAN}${tx_kbps} kbps${RESET}      "
    done
}

# ==========================================
# 8) OT / ÖZEL CİHAZ TARAMASI (nmap -sV)
# ==========================================
ot_device_scan() {
    if ! check_command nmap; then return; fi

    echo -e "${CYAN}[*] OT / Özel Cihaz Taraması (PLC, kamera, IP phone vb.)${RESET}"
    read -rp "Subnet (ör: 192.168.1.0/24): " subnet
    [ -z "$subnet" ] && echo -e "${RED}[!] Subnet boş olamaz.${RESET}" && return

    local outfile="$OUTPUT_DIR/ot_scan_$(echo "$subnet" | tr '/.' '_')_$(timestamp).txt"
    echo -e "${YELLOW}[*] nmap -sV çalışıyor, biraz sürebilir...${RESET}"
    nmap -sV "$subnet" -oN "$outfile" 2>/dev/null

    echo -e "${CYAN}[*] Olası OT / Kamera / IP telefon imzaları:${RESET}"
    grep -Ei "modbus|siemens|plc|camera|ip camera|DVR|SIP|VoIP|PBX|SCADA" "$outfile" || \
        echo -e "${YELLOW}Özel imza bulunamadı, detay için rapora bakın.${RESET}"

    echo -e "${GREEN}[✓] Rapor: $outfile${RESET}"
}

# =================================
# 9) GECİKME & JITTER MONİTÖRÜ
# =================================
latency_jitter_monitor() {
    echo -e "${CYAN}[*] Gecikme & Jitter Monitörü${RESET}"
    read -rp "Hedef IP/Host (ör: 8.8.8.8): " target
    [ -z "$target" ] && echo -e "${RED}[!] Hedef boş olamaz.${RESET}" && return

    echo -e "${YELLOW}[*] Çıkmak için CTRL+C.${RESET}"
    local prev_time=""
    while true; do
        local line cur_time jitter
        line=$(ping -c 1 -W 1 "$target" 2>/dev/null | grep "time=")
        if [ -z "$line" ]; then
            echo -e "\n${RED}[!] Zaman aşımı.${RESET}"
            sleep 1
            continue
        fi
        cur_time=$(echo "$line" | sed -n 's/.*time=\([0-9.]*\).*/\1/p')
        [ -z "$cur_time" ] && sleep 1 && continue
        if [ -n "$prev_time" ]; then
            jitter=$(awk "BEGIN {print $cur_time - $prev_time}")
        else
            jitter=0
        fi
        prev_time="$cur_time"
        echo -e "RTT: ${GREEN}${cur_time} ms${RESET} | Jitter (yaklaşık): ${CYAN}${jitter} ms${RESET}"
        sleep 1
    done
}

# ============================
# 10) VLAN BİLGİSİ (SNMP)
# ============================
vlan_snmp_scan() {
    if ! check_command snmpwalk; then return; fi

    echo -e "${CYAN}[*] VLAN Bilgisi (SNMP)${RESET}"
    read -rp "Switch IP: " sw
    [ -z "$sw" ] && echo -e "${RED}[!] IP boş olamaz.${RESET}" && return

    read -rp "SNMP community (boşsa varsayılan: $SNMP_COMMUNITY): " comm
    [ -z "$comm" ] && comm="$SNMP_COMMUNITY"

    local outfile="$OUTPUT_DIR/vlan_snmp_${sw}_$(timestamp).txt"
    echo -e "${YELLOW}[*] VLAN ve interface bilgisi alınıyor...${RESET}"

    {
        echo "===== VLAN adı/ID (Q-BRIDGE-MIB varsa) ====="
        snmpwalk -v2c -c "$comm" "$sw" 1.3.6.1.2.1.17.7.1.4.3.1.1 2>/dev/null
        echo
        echo "===== Interface listesi ====="
        snmpwalk -v2c -c "$comm" "$sw" 1.3.6.1.2.1.2.2.1.2 2>/dev/null
    } | tee "$outfile"

    echo -e "${GREEN}[✓] VLAN/Interface bilgisi kaydedildi: $outfile${RESET}"
}

main_menu() {
    local disclaimer_shown=0
    while true; do
        banner
        [ "$disclaimer_shown" -eq 0 ] && print_disclaimer && disclaimer_shown=1
        echo -e "${YELLOW}Çıktı klasörü: $OUTPUT_DIR${RESET}"
        echo
        echo -e "${CYAN}1) ARP Spoof / MITM Tespiti${RESET}"
        echo -e "${CYAN}2) Trafik Anomali Analizi (Mini IDS)${RESET}"
        echo -e "${CYAN}3) DHCP Rogue Server Tespiti${RESET}"
        echo -e "${CYAN}4) SNMP Cihaz Tarayıcı (subnet)${RESET}"
        echo -e "${CYAN}5) MAC–IP Listesi (ARP tablosu)${RESET}"
        echo -e "${CYAN}6) Brute-force Deneme Analizi (auth.log)${RESET}"
        echo -e "${CYAN}7) Canlı Bant Genişliği Takibi${RESET}"
        echo -e "${CYAN}8) OT / Özel Cihaz Taraması (nmap -sV)${RESET}"
        echo -e "${CYAN}9) Gecikme & Jitter Monitörü${RESET}"
        echo -e "${CYAN}10) VLAN Bilgisi (SNMP)${RESET}"
        echo
        echo -e "${RED}0) Çıkış${RESET}"
        echo
        read -rp "Seçim: " ch

        case "$ch" in
            1) arp_mitm_detect; pause ;;
            2) traffic_anomaly; pause ;;
            3) dhcp_rogue_detect; pause ;;
            4) snmp_scan_devices; pause ;;
            5) mac_ip_list; pause ;;
            6) bruteforce_analysis; pause ;;
            7) bandwidth_monitor ;;       # CTRL+C ile çıkar
            8) ot_device_scan; pause ;;
            9) latency_jitter_monitor ;;  # CTRL+C ile çıkar
            10) vlan_snmp_scan; pause ;;
            0) echo -e "${GREEN}Çıkılıyor.${RESET}"; exit 0 ;;
            *) echo -e "${RED}[!] Geçersiz seçim.${RESET}"; pause ;;
        esac
    done
}

case "${1:-}" in
    -h|--help)
        print_help
        exit 0
        ;;
    -v|--version)
        print_version
        exit 0
        ;;
esac

main_menu
