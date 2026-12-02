# SOAR-001-Wazuh-Shuffle-Enrichment
Automated SOC alert enrichment and false-positive triage lab using Wazuh SIEM, Shuffle SOAR, VirusTotal API v3, and Discord.

## 📌 Overview
This project demonstrates end-to-end Security Operations Center (SOC) alert automation, Threat Intelligence enrichment, and false-positive reduction using **Wazuh SIEM**, **Shuffle SOAR**, **VirusTotal API v3**, and **Discord**.

The workflow automates the Tier-1 analyst triage lifecycle across three stages:
1. **Alert Ingestion** — Forwarding high-severity security events (`Level >= 7`, such as SSH brute-force attacks) from Wazuh SIEM to Shuffle SOAR via webhook integration.
2. **Threat Intelligence Enrichment** — Automatically extracting the source IP (`$exec.all_fields.data.srcip`) and querying VirusTotal API v3 for multi-vendor reputation telemetry.
3. **Conditional Triage & Notification** — Filtering out single-vendor false positives (`malicious > 3` consensus threshold) and delivering formatted, actionable alerts to a Discord SOC channel.

> **Key Outcome:** Automated IOC enrichment and alert triage from raw endpoint log ingestion to Discord notification in under 6 seconds, eliminating manual IP lookups and suppressing single-engine false positives.

---

## 🏗️ Lab Environment & Architecture

```text
[Endpoint / Auth Logs]
       │
       ▼
[Wazuh SIEM Manager] ──(Alert Level >= 7 via custom-shuffle)──► [Shuffle SOAR Webhook]
                                                                       │
                                                                       ▼
                                                        [HTTP GET: VirusTotal API v3]
                                                       ($exec.all_fields.data.srcip)
                                                                       │
                                                                       ▼
                                                        [Conditional Triage (IF)]
                                                          (malicious > 3 engines)
                                                           ├── False ──► Drop (Noise Reduction)
                                                           └── True  ──► [HTTP POST: Discord Webhook]
```

### Tech Stack & Mapping
| Component | Technology / Specification |
| :--- | :--- |
| **SIEM** | Wazuh Manager & Dashboard |
| **SOAR** | Shuffle SOAR (Docker / Swarm) |
| **Host OS** | Ubuntu Server VM (8 GB RAM) |
| **Threat Intelligence** | VirusTotal REST API v3 (`/api/v3/ip_addresses/{ip}`) |
| **Alerting / ChatOps** | Discord Webhooks |
| **MITRE ATT&CK** | `T1110` — Brute Force (Validated via SSH Rule `5712`) |

---

## ⚙️ Implementation Phases

### Phase 1 — Wazuh SIEM to Shuffle SOAR Integration
* **Objective:** Configure Wazuh Manager to forward high-severity alerts (`Level >= 7`) to Shuffle's webhook listener.
* **Configuration (`/var/ossec/etc/ossec.conf`):**
  ```xml
  <integration>
    <name>custom-shuffle</name>
    <hook_url>http://<SHUFFLE_IP>:3001/api/v1/hooks/<WEBHOOK_ID></hook_url>
    <level>7</level>
    <alert_format>json</alert_format>
  </integration>
  ```
* **Result:** Wazuh triggers the webhook automatically upon detecting matching security rules and transmits the nested JSON alert structure (`all_fields`).

---

### Phase 2 — Threat Intelligence Enrichment (VirusTotal API v3)
* **Objective:** Query VirusTotal automatically for every extracted source IP without container overhead.
* **Playbook Configuration (`Http 1` — `GET`):**
  * **Endpoint:** `https://www.virustotal.com/api/v3/ip_addresses/$exec.all_fields.data.srcip`
  * **Authentication:** `x-apikey` request header
* **Result:** Returns HTTP `200 OK` along with `last_analysis_stats` (malicious, suspicious, harmless, undetected counts) for downstream decision-making.

---

### Phase 3 — Alert Tuning & False-Positive Reduction
* **Root Cause / Noise Identification:** During validation with public DNS infrastructure (`8.8.8.8`), a single VirusTotal engine flagged the IP as malicious (`malicious == 1`), which initially triggered a false-positive notification under a `> 0` rule.
* **Engineering Remediation:** Updated the conditional branch (`Http 1` $\rightarrow$ `Http 1 copy`) to require multi-engine consensus before alerting:
  ```text
  $http_1.body.data.attributes.last_analysis_stats.malicious > 3
  ```
* **Notification Payload (`Http 1 copy` — `POST` to Discord):**
  ```json
  {
    "username": "Shuffle SOAR Bot",
    "content": "🚨 **ALERT SOC (Wazuh + VirusTotal)**\n**Zdarzenie:** $exec.all_fields.rule.description (Poziom: $exec.all_fields.rule.level)\n**Adres IP:** `$exec.all_fields.data.srcip`\n**Detekcje VirusTotal (Malicious):** `$http_1.body.data.attributes.last_analysis_stats.malicious`"
  }
  ```

---

## 🧪 Validation & Test Matrix

End-to-end validation was performed using both benign/noisy infrastructure and simulated SSH brute-force events (`Rule 5712`, `Level 10`):

```bash
for i in {1..8}; do logger -t sshd -p auth.info "Failed password for invalid user admin from 185.220.101.1 port 44321 ssh2"; done
```

| Test Scenario | VirusTotal Result | Expected Outcome | Status |
| :--- | :--- | :--- | :--- |
| Benign / Noisy IP (`8.8.8.8`) | `malicious: 1` | Dropped by `IF > 3` condition (No Discord alert) | ✅ **PASS** |
| Local Internal IP (`192.168.0.x`) | `malicious: 0` | Dropped by `IF > 3` condition (No Discord alert) | ✅ **PASS** |
| Simulated SSH Brute-Force (`185.220.101.1`, Rule `5712`) | `malicious: 14` | Enriched & delivered to Discord channel | ✅ **PASS** |

---

## 📸 Evidence & Screenshots

### 1. Shuffle SOAR Playbook & Conditional Logic
![Shuffle Workflow](screenshots/01-shuffle-workflow.png)

### 2. Playbook Execution & VirusTotal Enrichment (`200 OK`)
![Shuffle Execution](screenshots/02-execution-details.png)

### 3. Enriched SOC Alert Delivered to Discord
![Discord Alert](screenshots/03-discord-alert.png)

### 4. False-Positive Suppression (`8.8.8.8` Dropped)
![False Positive Drop](screenshots/04-false-positive-drop.png)

---

## 🔧 Troubleshooting & Engineering Notes
* **Resource Optimization (8 GB RAM Lab):** Tuned OpenSearch JVM heap (`OPENSEARCH_JAVA_OPTS="-Xms1024m -Xmx1024m"`) and set `SHUFFLE_APP_REPLICAS=1` to run the combined Wazuh + Shuffle stack reliably on a single virtual machine.
* **HTTP Client Resilience:** Configured explicit connection timeouts (`Timeout: 10`) on cloned HTTP POST actions to avoid Python `requests` zero-timeout exceptions.
* **Payload Schema Mapping:** Adjusted JSON path extraction from `$exec.data.srcip` to `$exec.all_fields.data.srcip` to match Wazuh's `custom-shuffle` integration wrapper.

---

## 🎯 Key Takeaways
* Integrated **Wazuh SIEM** with **Shuffle SOAR** to automate Tier-1 alert triage and IOC enrichment.
* Built resilient REST API integrations (`GET` / `POST`) using native HTTP nodes and dynamic JSON parsing.
* Applied **Alert Tuning** principles to eliminate single-vendor Threat Intelligence false positives before analyst escalation.
