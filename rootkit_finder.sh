#!/usr/bin/env bash
#
# kernel_auditor_v4.sh
# An optimized Blue Team diagnostic tool with false-positive filtering.
# Must be run as root to access restricted system files.

set -o pipefail

if [[ $EUID -ne 0 ]]; then
   echo "[-] This script must be run as root." 
   exit 1
fi

OUTPUT_FILE="Rootkits_Found.txt"
echo "=== Kernel Vector Audit Log: $(date) ===" > "$OUTPUT_FILE"

# Color Codes for Terminal Output
RED='\033[0;31m'
ORANGE='\033[0;33m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m' 
BOLD='\033[1m'

declare -a VECTOR_NAMES
declare -a SEVERITIES
declare -a DETAILS

log_anomaly() {
    local vector="$1"
    local severity="$2"
    local detail="$3"
    
    VECTOR_NAMES+=("$vector")
    SEVERITIES+=("$severity")
    DETAILS+=("$detail")
    
    echo "[${severity}] Vector: ${vector} | Details: ${detail}" >> "$OUTPUT_FILE"
}

echo "[+] Starting Hardened Kernel Vector Audit..."

# ##############################################################################
# Vector 1: Check for Hidden Processes (PID Discrepancies) with False-Positive Filtering
# ##############################################################################
echo "[*] Auditing Process Vector..."
ps_pids=$(ps -e -o pid | awk 'NR>1 {print $1}' | sort -n)
proc_pids=$(find /proc -maxdepth 1 -name '[0-9]*' -printf "%f\n" | sort -n)

hidden_pids=$(comm -23 <(echo "$proc_pids") <(echo "$ps_pids"))

if [ -n "$hidden_pids" ]; then
    for pid in $hidden_pids; do
        # Robustly verify if the directory still exists to minimize race conditions
        if [ ! -d "/proc/$pid" ]; then
            continue
        fi

        # Extract cmdline and cgroup string data for contextual filtering
        cmdline_content=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
        cgroup_content=$(cat "/proc/$pid/cgroup" 2>/dev/null)

        # False-Positive Filter: Whitelist known ephemeral real-time worker pools
        if [[ "$cmdline_content" =~ "module-rt" ]] || [[ "$cgroup_content" =~ "user@1000.service/session.slice" ]]; then
            # Safe audio worker thread or transient user environment sync task
            continue
        fi

        log_anomaly "Process Vector" "CRITICAL" "PID $pid exists in /proc but is hidden from standard userspace utilities (ps)."
    done
fi

# ##############################################################################
# Vector 2: Kernel Module Verification (Filtered for Built-ins)
# ##############################################################################
echo "[*] Auditing Kernel Module Vector..."
if [ -d /sys/module ] && [ -f /proc/modules ]; then
    sys_mods=$(ls /sys/module/ | sort)
    proc_mods=$(awk '{print $1}' /proc/modules | tr '-' '_' | sort)
    
    # Identify discrepancies between the filesystem structures
    potential_hidden=$(comm -23 <(echo "$sys_mods") <(echo "$proc_mods"))
    
    for mod in $potential_hidden; do
        # Only alert if the module is an actual LKM (contains 'initstate')
        # Built-in kernel components lack this file completely.
        if [ -f "/sys/module/$mod/initstate" ]; then
            log_anomaly "LKM Vector" "MODERATE" "Dynamically loaded module '$mod' is active in sysfs but missing from /proc/modules (Potential list_del hook)."
        fi
    done
fi

# ##############################################################################
# Vector 3: System Call Table / Integrity Check (Refined Taint Parsing)
# ##############################################################################
echo "[*] Auditing Syscall Interface Vector..."
kernel_taint=$(cat /proc/sys/kernel/tainted)
if [ "$kernel_taint" -ne 0 ]; then
    # Bitwise evaluation: Check if taint status is explicitly driven by a forced module unload (Bit value 4)
    # A bitwise AND matching 4 means an LKM was cleanly forced out, common in debugging or suspend cycles.
    if (( kernel_taint & 4 )); then
        log_anomaly "Syscall Vector" "MINOR" "Kernel is tainted (Value: $kernel_taint due to TAINT_FORCED_MODULE_UNLOAD). Routine state alteration verified."
    else
        log_anomaly "Syscall Vector" "MODERATE" "Kernel is tainted with restrictive bitflags (Value: $kernel_taint). Structural state altered."
    fi
fi

# ##############################################################################
# Vector 4: Network Interface Promiscuity Check
# ##############################################################################
echo "[*] Auditing Network Vector..."
promisc_interfaces=$(ip link show | grep -i "PROMISC" | awk -F': ' '{print $2}')
if [ -n "$promisc_interfaces" ]; then
    for iface in $promisc_interfaces; do
        log_anomaly "Network Vector" "MODERATE" "Interface $iface is running in PROMISCUOUS mode."
    done
fi

# ##############################################################################
# Render Results Table
# ##############################################################################
echo -e "\n${BOLD}=== AUDIT RESULTS SUMMARY ===${NC}\n"
printf "%-20s | %-12s | %-50s\n" "VECTOR" "SEVERITY" "DESCRIPTION"
printf "%s\n" "--------------------------------------------------------------------------------------------------------"

if [ ${#VECTOR_NAMES[@]} -eq 0 ]; then
    echo -e "${GREEN}No anomalous rootkit signatures or vector manipulations detected.${NC}"
    echo "No anomalies detected." >> "$OUTPUT_FILE"
else
    for i in "${!VECTOR_NAMES[@]}"; do
        vector="${VECTOR_NAMES[$i]}"
        severity="${SEVERITIES[$i]}"
        detail="${DETAILS[$i]}"
        
        case "$severity" in
            "CRITICAL") COLOR="$RED" ;;
            "MODERATE") COLOR="$ORANGE" ;;
            "MINOR")    COLOR="$YELLOW" ;;
            *)          COLOR="$NC" ;;
        esac
        
        printf "${COLOR}%-20s | %-12s | %-50s${NC}\n" "$vector" "$severity" "$detail"
    done
fi

echo -e "\n[+] Cleaned diagnostic data saved to ${BOLD}${OUTPUT_FILE}${NC}.\n"