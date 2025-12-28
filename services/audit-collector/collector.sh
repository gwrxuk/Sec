#!/bin/bash
# ══════════════════════════════════════════════════════════════════════════════
# AUDIT LOG COLLECTOR
# ══════════════════════════════════════════════════════════════════════════════
#
# This script:
# 1. Monitors audit log directories
# 2. Compresses and archives old logs
# 3. Creates tamper-evident checksums
# 4. Enforces retention policy (7 years for HIPAA)
#
# ══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

# Configuration
AUDIT_DIR="${AUDIT_DIR:-/var/log/audit}"
ARCHIVE_DIR="${ARCHIVE_DIR:-/var/log/archive}"
RETENTION_DAYS="${RETENTION_DAYS:-2555}"  # 7 years for HIPAA
ENCRYPTION_ENABLED="${ENCRYPTION_ENABLED:-true}"
TAMPER_PROOF="${TAMPER_PROOF:-true}"
ARCHIVE_INTERVAL="${ARCHIVE_INTERVAL:-86400}"  # 1 day in seconds
CHECK_INTERVAL="${CHECK_INTERVAL:-300}"  # 5 minutes

# Initialize
echo "$(date -Iseconds) [INFO] Starting Audit Log Collector"
echo "$(date -Iseconds) [INFO] Configuration:"
echo "  - AUDIT_DIR: ${AUDIT_DIR}"
echo "  - ARCHIVE_DIR: ${ARCHIVE_DIR}"
echo "  - RETENTION_DAYS: ${RETENTION_DAYS}"
echo "  - ENCRYPTION_ENABLED: ${ENCRYPTION_ENABLED}"
echo "  - TAMPER_PROOF: ${TAMPER_PROOF}"

# Create health file
touch "${AUDIT_DIR}/.healthy"

# Function to generate checksum
generate_checksum() {
    local file="$1"
    local checksum
    checksum=$(sha256sum "$file" | awk '{print $1}')
    echo "$checksum"
}

# Function to create tamper-evident manifest
create_manifest() {
    local archive_file="$1"
    local manifest_file="${archive_file}.manifest"
    
    echo "{" > "$manifest_file"
    echo "  \"file\": \"$(basename "$archive_file")\"," >> "$manifest_file"
    echo "  \"created\": \"$(date -Iseconds)\"," >> "$manifest_file"
    echo "  \"size\": $(stat -c%s "$archive_file")," >> "$manifest_file"
    echo "  \"sha256\": \"$(generate_checksum "$archive_file")\"," >> "$manifest_file"
    echo "  \"hostname\": \"${HOSTNAME:-unknown}\"," >> "$manifest_file"
    echo "  \"retention_until\": \"$(date -Iseconds -d "+${RETENTION_DAYS} days")\"" >> "$manifest_file"
    echo "}" >> "$manifest_file"
    
    # Sign the manifest (in production, use proper PKI)
    if [ "$TAMPER_PROOF" = "true" ]; then
        local manifest_checksum
        manifest_checksum=$(generate_checksum "$manifest_file")
        echo "$manifest_checksum" > "${manifest_file}.sig"
    fi
    
    echo "$(date -Iseconds) [INFO] Created manifest for: $(basename "$archive_file")"
}

# Function to archive logs
archive_logs() {
    echo "$(date -Iseconds) [INFO] Starting log archival process"
    
    # Find log files older than 1 day
    find "$AUDIT_DIR" -name "*.log" -o -name "*.jsonl" | while read -r logfile; do
        # Skip if file is less than 1 day old
        if [ "$(find "$logfile" -mtime +0 2>/dev/null)" ]; then
            local basename
            basename=$(basename "$logfile")
            local datestamp
            datestamp=$(date +%Y%m%d%H%M%S)
            local archive_name="${basename%.log}-${datestamp}.log.gz"
            local archive_path="${ARCHIVE_DIR}/${archive_name}"
            
            echo "$(date -Iseconds) [INFO] Archiving: $basename"
            
            # Compress the log file
            gzip -c "$logfile" > "$archive_path"
            
            # Create tamper-evident manifest
            if [ "$TAMPER_PROOF" = "true" ]; then
                create_manifest "$archive_path"
            fi
            
            # Clear the original log file (keep it for rotation)
            : > "$logfile"
            
            echo "$(date -Iseconds) [INFO] Archived: $archive_name"
        fi
    done
}

# Function to enforce retention policy
enforce_retention() {
    echo "$(date -Iseconds) [INFO] Enforcing retention policy (${RETENTION_DAYS} days)"
    
    # Find and remove archives older than retention period
    find "$ARCHIVE_DIR" -name "*.gz" -mtime +${RETENTION_DAYS} | while read -r oldfile; do
        echo "$(date -Iseconds) [INFO] Removing expired archive: $(basename "$oldfile")"
        rm -f "$oldfile" "${oldfile}.manifest" "${oldfile}.manifest.sig"
    done
}

# Function to verify archive integrity
verify_integrity() {
    echo "$(date -Iseconds) [INFO] Verifying archive integrity"
    
    find "$ARCHIVE_DIR" -name "*.manifest" | while read -r manifest; do
        local archive_file="${manifest%.manifest}"
        
        if [ -f "$archive_file" ]; then
            local expected_hash
            local actual_hash
            expected_hash=$(jq -r '.sha256' "$manifest")
            actual_hash=$(generate_checksum "$archive_file")
            
            if [ "$expected_hash" != "$actual_hash" ]; then
                echo "$(date -Iseconds) [ALERT] INTEGRITY VIOLATION: $(basename "$archive_file")"
                echo "$(date -Iseconds) [ALERT] Expected: $expected_hash"
                echo "$(date -Iseconds) [ALERT] Actual: $actual_hash"
                # In production: send alert to security team
            fi
        fi
    done
}

# Function to collect statistics
collect_stats() {
    local log_count
    local archive_count
    local total_size
    
    log_count=$(find "$AUDIT_DIR" -name "*.log" -o -name "*.jsonl" | wc -l)
    archive_count=$(find "$ARCHIVE_DIR" -name "*.gz" 2>/dev/null | wc -l)
    total_size=$(du -sh "$ARCHIVE_DIR" 2>/dev/null | awk '{print $1}' || echo "0")
    
    echo "$(date -Iseconds) [STATS] Active logs: $log_count, Archives: $archive_count, Total size: $total_size"
}

# Main loop
last_archive=0
last_integrity_check=0

while true; do
    current_time=$(date +%s)
    
    # Update health file
    touch "${AUDIT_DIR}/.healthy"
    
    # Archive logs periodically
    if [ $((current_time - last_archive)) -ge $ARCHIVE_INTERVAL ]; then
        archive_logs
        enforce_retention
        last_archive=$current_time
    fi
    
    # Verify integrity periodically (every 6 hours)
    if [ $((current_time - last_integrity_check)) -ge 21600 ]; then
        verify_integrity
        last_integrity_check=$current_time
    fi
    
    # Collect stats
    collect_stats
    
    # Sleep before next check
    sleep $CHECK_INTERVAL
done

