#!/usr/bin/env bash
# ============================================================
#                  ATTA-UR-REHMAN
# ============================================================
# Display banner on runtime
echo "============================================"
echo "        ATTA-UR-REHMAN - SOC TOOL"
echo "============================================"
# ============================================================
# PYTHON SOC TOOL - BASH EDITION (Defensive & Educational)
# Version: 1.0.0
# License: MIT
# Author: Your Name
# ============================================================
# FEATURES:
# 1. Port Scanning (nc)
# 2. Malware Detection (md5 + file extensions)
# 3. Log Monitoring (real-time tail)
# 4. Phishing Detection (keyword + URL scan)
# 5. Ransomware Alerts (folder monitoring via inotify)
# ============================================================
# REQUIREMENTS:
# sudo apt install netcat inotify-tools coreutils grep
# ============================================================

REPORT_DIR="soc_reports"
LOG_FILE="$REPORT_DIR/soc_alerts.log"
SIGNATURES_FILE="signatures.txt"

SUSPICIOUS_EXT=(".exe" ".bat" ".vbs" ".js" ".ps1")
LOG_KEYWORDS=("failed login" "unauthorized" "sql" "xss" "denied")
PHISHING_KEYWORDS=("urgent" "verify" "password" "login" "account" "click")
RANSOMWARE_EXTS=(".encrypted" ".locked" ".crypt" ".enc")

mkdir -p "$REPORT_DIR"

log_alert() {
    local MODULE="$1"
    local MESSAGE="$2"
    local TS
    TS=$(date -u "+%Y-%m-%d %H:%M:%S UTC")
    echo "[$TS] [$MODULE] $MESSAGE" | tee -a "$LOG_FILE"
}

# ============================================================
# 1. PORT SCANNER
# ============================================================
port_scanner() {
    read -p "Enter target host/IP: " TARGET
    read -p "Start port: " START
    read -p "End port: " END

    echo "Scanning $TARGET from port $START to $END..."

    for ((port=START; port<=END; port++)); do
        nc -z -w1 "$TARGET" "$port" 2>/dev/null
        if [ $? -eq 0 ]; then
            log_alert "PortScanner" "Port $port is OPEN on $TARGET"
        fi
    done
}

# ============================================================
# 2. MALWARE DETECTION
# ============================================================
malware_scan() {
    read -p "Enter folder to scan: " FOLDER

    if [ ! -d "$FOLDER" ]; then
        echo "Invalid folder"
        return
    fi

    echo "Scanning for suspicious files and known malware hashes..."

    find "$FOLDER" -type f | while read -r FILE; do
        EXT=".${FILE##*.}"
        for BAD in "${SUSPICIOUS_EXT[@]}"; do
            if [[ "$EXT" == "$BAD" ]]; then
                log_alert "Malware" "Suspicious extension: $FILE"
            fi
        done

        if [ -f "$SIGNATURES_FILE" ]; then
            HASH=$(md5sum "$FILE" 2>/dev/null | awk '{print $1}')
            if grep -qi "$HASH" "$SIGNATURES_FILE"; then
                log_alert "Malware" "Signature match detected: $FILE"
            fi
        fi
    done
}

# ============================================================
# 3. LOG MONITOR
# ============================================================
log_monitor() {
    read -p "Enter log file path: " LOGPATH
    if [ ! -f "$LOGPATH" ]; then
        echo "Log file not found"
        return
    fi

    echo "Monitoring log in real-time... (CTRL+C to stop)"
    tail -f "$LOGPATH" | while read -r LINE; do
        for WORD in "${LOG_KEYWORDS[@]}"; do
            if echo "$LINE" | grep -qi "$WORD"; then
                log_alert "LogMonitor" "Threat keyword detected: $LINE"
            fi
        done
    done
}

# ============================================================
# 4. PHISHING DETECTOR
# ============================================================
phishing_detector() {
    echo "Paste email/message text, end with CTRL+D:" 
    TEXT=$(cat)
    SCORE=0

    for WORD in "${PHISHING_KEYWORDS[@]}"; do
        if echo "$TEXT" | grep -qi "$WORD"; then
            ((SCORE+=2))
        fi
    done

    if echo "$TEXT" | grep -Eqi "https?://"; then
        ((SCORE+=3))
    fi

    if [ "$SCORE" -ge 5 ]; then
        log_alert "Phishing" "HIGH RISK phishing content detected (score=$SCORE)"
    else
        echo "Phishing Risk Score: $SCORE (Low/Medium)"
    fi
}

# ============================================================
# 5. RANSOMWARE FOLDER MONITOR
# ============================================================
ransomware_monitor() {
    read -p "Enter folder to monitor: " WATCHDIR

    if [ ! -d "$WATCHDIR" ]; then
        echo "Invalid folder"
        return
    fi

    echo "Monitoring folder for ransomware behavior... (CTRL+C to stop)"

    inotifywait -m -r -e create,modify "$WATCHDIR" | while read -r DIR EVENT FILE; do
        EXT=".${FILE##*.}"
        for BAD in "${RANSOMWARE_EXTS[@]}"; do
            if [[ "$EXT" == "$BAD" ]]; then
                log_alert "Ransomware" "Encrypted file activity detected: $DIR$FILE"
            fi
        done
    done
}

# ============================================================
# VIEW ALERTS
# ============================================================
view_alerts() {
    if [ -f "$LOG_FILE" ]; then
        cat "$LOG_FILE"
    else
        echo "No alerts yet."
    fi
}

# ============================================================
# MAIN MENU
# ============================================================
while true; do
    echo ""
    echo "========== BASH SOC SECURITY TOOL =========="
    echo "1) Port Scan"
    echo "2) Malware Scan"
    echo "3) Log Monitor"
    echo "4) Phishing Detection"
    echo "5) Ransomware Folder Monitor"
    echo "6) View Alerts"
    echo "7) Exit"
    echo "============================================"
    read -p "Select an option: " CHOICE

    case "$CHOICE" in
        1) port_scanner ;;
        2) malware_scan ;;
        3) log_monitor ;;
        4) phishing_detector ;;
        5) ransomware_monitor ;;
        6) view_alerts ;;
        7) echo "Exiting SOC Tool..."; exit 0 ;;
        *) echo "Invalid option. Try again." ;;
    esac

    echo ""
    read -p "Press Enter to return to menu..." DUMMY

done
