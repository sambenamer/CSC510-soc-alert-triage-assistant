# Sammy Noman; CSC510 Fall 2026; Final Project
# CSC510Triage: SOC Log & Vulnerability Triage Assistant
# Project Proposal

# Target User & Problem
**Target User:** Tier-1 Security Operations Center (SOC) analysts and junior system administrators reviewing Linux/web server authentication logs and vulnerability scanner exports.  
**The Problem:** Analysts routinely inspect raw `auth.log`, SSH, firewall, and CVE scanner alerts to determine whether anomalous activity represents an active intrusion or benign noise. Pasting raw server logs or internal vulnerability outputs into public third-party AI tools violates security policy because they expose internal hostnames, IP addresses, usernames, and unpatched infrastructure details. Running a local LLM on an analyst's laptop is often infeasible due to hardware limits, and analysts need a centralized, authenticated portal to save and retrieve triage findings across shifts.

# Workflow:
1. **Authentication:** A SOC Lead (administrator) provisions analyst accounts via the admin console. An analyst signs in through the web frontend using their username and password.

2. **Telemetry & CSV Submission:** The analyst pastes raw authentication/firewall logs and optionally uploads a vulnerability scanner .csv file in the Triage Workspace, then clicks **Analyze via Private vLLM**.

3. **Private AI Triage & Enrichment:** The backend validates the user's live session, correlates any CVE identifiers against a local CISA Known Exploited Vulnerabilities (KEV) CSV catalog, and forwards the prompt to a private **vLLM** server inside the AWS VPC.

4. **Review & Persist:** The model returns a structured triage report containing a summary, MITRE ATT&CK tactic/technique mapping, CISA KEV correlation, quoted suspicious indicators, severity verdict, and three concrete remediation steps. The analyst saves the report under a custom title.

5. **Retrieve & Access Control:** When the analyst signs in again later—even after an application restart—their saved reports are retrieved exclusively for their account. Regular analysts receive are unable to access and recived `403 Forbidden` on admin endpoints. Deleting an analyst account immediately revokes active sessions and future logins.

### Cloud Resources & Why Cloud Is Required
* **AWS EC2 (Application & Inference Host):** Hosts the FastAPI web frontend/backend and the private vLLM inference server, providing centralized LLM execution without requiring local GPU/RAM on analyst workstations.

* **Persistent Storage / Database (SQLite on EBS):** Stores bcrypt-hashed user credentials, role assignments (admin vs. user), and user-owned triage reports across application restarts.

* **AWS VPC & Security Groups (Network Isolation):** Exposes only the web frontend port (8000) to the public internet while keeping the vLLM endpoint (127.0.0.1:8001) and SQLite database unreachable from the public internet.