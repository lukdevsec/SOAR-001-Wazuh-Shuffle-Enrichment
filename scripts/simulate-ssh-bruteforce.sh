#!/usr/bin/env bash
# Simulates SSH brute-force attempts from a known malicious IOC (185.220.101.1)
# to trigger Wazuh Rule 5712 (Level 10) and validate the Shuffle SOAR pipeline.

MALICIOUS_IP="185.220.101.1"
BENIGN_IP="8.8.8.8"

echo "[*] Injecting simulated SSH brute-force logs for malicious IP: $MALICIOUS_IP"
for i in {1..8}; do
  logger -t sshd -p auth.info "Failed password for invalid user admin from $MALICIOUS_IP port 44321 ssh2"
done

echo "[+] Done. Check Wazuh alerts.json, Shuffle Executions, and Discord."