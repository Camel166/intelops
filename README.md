# IntelOps — Cyber Threat Intelligence Aggregator & IOC Dashboard

**Project Code:** SY-CSDF-P02  
**Course:** B.Voc Cybersecurity & Digital Forensics  
**University:** University of Mumbai  
**Project Type:** Academic cybersecurity project

IntelOps is a web-based Cyber Threat Intelligence (CTI) dashboard designed to organise and explore Indicators of Compromise (IOCs). It brings together a GitHub-hosted CSV inventory, IOC search and filtering, inventory visualisations, dataset status information, CSV export, and on-demand VirusTotal lookups through a Cloudflare Worker backend.

> **Project scope:** IntelOps is an academic IOC investigation-support dashboard. It is not a production Security Operations Center (SOC), an automated malware-verdict engine, or a replacement for a full CTI platform.

## Live Project

- **Dashboard:** <https://intelops.goldencruise.workers.dev/#overview>
- **GitHub repository:** <https://github.com/Camel166/intelops/tree/main/IntelOps_Dashboard>

## Table of Contents

- [Project Objectives](#project-objectives)
- [Dashboard Modules](#dashboard-modules)
- [Technology Stack](#technology-stack)
- [System Architecture](#system-architecture)
- [IOC Dataset Structure](#ioc-dataset-structure)
- [How Dataset Updates Work](#how-dataset-updates-work)
- [VirusTotal Integration](#virustotal-integration)
- [Cloudflare Worker Configuration](#cloudflare-worker-configuration)
- [Running and Deployment](#running-and-deployment)
- [Data Handling and Limitations](#data-handling-and-limitations)
- [Security and Responsible Use](#security-and-responsible-use)
- [Project Structure](#project-structure)
- [Future Scope](#future-scope)

## Project Objectives

1. Provide a central interface for viewing and exploring IOC records.
2. Organise IP addresses, domains, URLs, and file hashes into a structured inventory.
3. Support IOC search, filtering, basic manual entries, and CSV export.
4. Provide visual summaries of the available IOC inventory.
5. Display the loading status and record counts of the GitHub-hosted CSV datasets.
6. Integrate VirusTotal for on-demand IOC lookups and file submissions through a server-side API layer.
7. Provide introductory IOC investigation and lifecycle guidance.

## Dashboard Modules

IntelOps contains eight main dashboard sections.

| Module | Description |
|---|---|
| **SOC Overview** | Displays total unique IOCs, counts by broad indicator category, an IOC distribution visualisation, and an inventory preview. Observation timelines are unavailable when the source data does not contain reliable timestamps. |
| **IOC Explorer** | Allows users to search and filter records, add temporary manual entries, edit or delete those temporary entries, and export the currently filtered inventory. See the persistence note below. |
| **VirusTotal Scan** | Sends an IP address, domain, URL, or file hash to the backend for an on-demand VirusTotal lookup and displays available detection statistics and engine results. |
| **IOC Guide** | Explains IOC types, why indicators matter, and a suggested process for validating and investigating them. |
| **Threat Analytics** | Displays visual summaries of the indicator types and broad IOC categories in the loaded inventory. |
| **Feed Monitoring / Dataset Monitoring** | Shows the loading state and record counts for the GitHub-hosted IP, domain, and hash CSV files. Users can manually reload the datasets. |
| **IOC Lifecycle** | Presents IOC freshness concepts and suggested lifecycle thresholds. Automated lifecycle tracking is not implemented in the current dashboard. |
| **Reports & Export** | Downloads the currently filtered IOC inventory as a CSV file. |

## Technology Stack

| Component | Technology / service | Role |
|---|---|---|
| Frontend | HTML5, CSS3, JavaScript | Dashboard interface, navigation, IOC tables, charts, and user interactions |
| IOC dataset hosting | GitHub repository and CSV files | Hosts the central IP, domain, and file-hash datasets |
| Backend/API layer | Cloudflare Workers | Handles the dashboard's `/api/*` requests and server-side VirusTotal communication |
| Threat-intelligence service | VirusTotal API v3 | Provides on-demand IOC lookups and accepts file submissions for analysis |
| Deployment configuration | Wrangler (`wrangler.jsonc`) | Defines the Worker entry point and static asset configuration |

## System Architecture

The current dashboard uses two main data paths.

### 1. IOC inventory path

1. The browser loads the IntelOps frontend.
2. `js/app.js` requests the public CSV files hosted in the GitHub repository.
3. The browser parses the records, combines the datasets, removes duplicate type/value pairs, and updates the dashboard tables, counts, and charts.
4. Users can search, filter, and export the currently visible inventory.
5. Manually added records in the current interface are held temporarily in the browser's `sessionStorage`.

### 2. VirusTotal lookup path

1. The user submits an IOC through the VirusTotal section.
2. The frontend sends the request to the IntelOps Cloudflare Worker.
3. The Worker uses the `VIRUSTOTAL_API_KEY` secret to call the VirusTotal API.
4. The Worker returns the available analysis information to the browser.
5. The dashboard displays the detection summary and available engine results.

```text
GitHub CSV datasets ──HTTP──> IntelOps browser dashboard
                                      │
                                      ├── Search / filter / visualise / export
                                      │
                                      └── /api/vt/* request
                                               │
                                               v
                                      Cloudflare Worker
                                               │
                                      VIRUSTOTAL_API_KEY
                                               │
                                               v
                                         VirusTotal API
```

**Architecture clarification:** The active frontend currently reads the public CSV files directly from GitHub. The VirusTotal requests are routed through the Cloudflare Worker. The Worker source also contains GitHub-backed `/api/iocs` routes, but the current `js/app.js` IOC Explorer does not call those routes. Therefore, the current browser-based Add/Edit/Delete actions must not be described as writing changes back to the GitHub CSV files.

## IOC Dataset Structure

The dashboard currently loads these three CSV files:

| File | Contents |
|---|---|
| `ips.csv` | IPv4 and IPv6 indicators |
| `domains.csv` | Domain and URL indicators supported by the dataset format |
| `hashes.csv` | MD5, SHA1, and SHA256 file hashes |

The active frontend expects a simple two-column CSV format with a header row:

```csv
type,value
IPv4,203.0.113.10
Domain,example.test
SHA256,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

The values above are illustrative examples only; they are not presented as live threat indicators.

## How Dataset Updates Work

To update the central inventory used by the deployed dashboard:

1. Open the `IntelOps_Dashboard/datasets/` directory in the GitHub repository.
2. Open the relevant CSV file: `ips.csv`, `domains.csv`, or `hashes.csv`.
3. Add, correct, or remove records while preserving the `type,value` header and two-column format.
4. Review the changes for valid indicator types, formatting errors, and duplicates.
5. Commit the changes to the repository's active `main` branch.
6. Reload the dashboard or use **Reload datasets** in the Dataset Monitoring section.

The frontend also refreshes the GitHub CSV datasets periodically while the page is open. Dataset changes should appear after the updated files are available from GitHub and the dashboard reloads them.

### Important: Manual entries in IOC Explorer

In the current frontend implementation, records added through the dashboard are temporary browser entries stored in `sessionStorage`. They can be edited or deleted in that browser tab, but they are not committed to the GitHub CSV files and are not shared as permanent central records. Export the inventory if a local copy is needed. To make a permanent central dataset change, update the relevant CSV file in GitHub as described above.

## VirusTotal Integration

IntelOps uses the VirusTotal API v3 for **on-demand IOC lookups**. It is not configured as a bulk IOC feed.

### Supported lookup types

- IP addresses (IPv4 / IPv6)
- Domains
- URLs
- File hashes (MD5, SHA1, SHA256)

### Lookup response

Depending on the information available from VirusTotal, the dashboard can display:

- Malicious detection count
- Suspicious detection count
- Harmless detection count
- Undetected count
- Individual security-engine results
- Available analysis metadata and a VirusTotal report link

### File submission

The dashboard includes a file submission interface with a maximum upload size of **32 MB**. The Worker accepts the file and submits it to VirusTotal. The Worker source also includes an endpoint for retrieving an analysis by its analysis ID. Check the deployed interface before presenting file-analysis retrieval as a complete user-facing workflow; the current page markup may not expose every backend analysis-retrieval operation.

VirusTotal detections are external security-engine results. They are useful investigative context, not an unquestionable verdict that a file or indicator is malicious or harmless.

## Cloudflare Worker Configuration

The Cloudflare Worker entry point is `src/index.js`. The `wrangler.jsonc` configuration identifies the Worker entry point and serves the dashboard files as static assets. Requests under `/api/*` are routed through the Worker.

### Required VirusTotal secret

Configure the following secret in the Cloudflare Worker settings:

| Secret name | Purpose |
|---|---|
| `VIRUSTOTAL_API_KEY` | Authenticates server-side requests to VirusTotal |

In the Cloudflare dashboard, open the `intelops` Worker and navigate to **Settings → Variables and Secrets**. Add `VIRUSTOTAL_API_KEY` as a **Secret** and provide the key as its value. Do not place the key in HTML, frontend JavaScript, the repository, screenshots, or presentation files.

### Additional GitHub management routes in Worker source

The Worker source also contains GitHub-backed IOC API routes. These use the following secrets when those routes are enabled and used:

| Secret name | Purpose |
|---|---|
| `GITHUB_TOKEN` | Authenticates the Worker to the GitHub Contents API |
| `INTEL_OPS_ADMIN_KEY` | Protects write operations to the Worker IOC management routes |

These routes are present in the Worker source, but they are not connected to the current `js/app.js` IOC Explorer workflow. Do not claim that the dashboard's current manual Add/Edit/Delete actions update GitHub until the frontend is integrated with those routes and that behaviour has been tested.

### Worker API routes in the source

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | Reports backend status and whether configured secrets are present; it does not return secret values. |
| `GET` | `/api/vt/lookup?type={type}&value={value}` | Requests an on-demand VirusTotal lookup. |
| `POST` | `/api/vt/files` | Submits a file for VirusTotal analysis; maximum size is 32 MB. |
| `GET` | `/api/vt/analysis/{analysis_id}` | Retrieves the status and available results for an uploaded-file analysis. |
| `GET` | `/api/iocs` | GitHub-backed IOC read route in the Worker source; not currently called by the active frontend inventory loader. |
| `POST`, `PUT`, `DELETE` | `/api/iocs` | Protected GitHub-backed IOC management routes in the Worker source; not currently called by the active frontend IOC Explorer. |

## Running and Deployment

### Deployed version

For the complete deployed experience, use the live dashboard:

<https://intelops.goldencruise.workers.dev/#overview>

The deployed Worker is required for the VirusTotal `/api/*` functionality. Opening the HTML as a local file or hosting it on a static-only server does not automatically provide the Cloudflare Worker API routes.

### Cloudflare deployment configuration

The repository includes `wrangler.jsonc` with:

- Worker name: `intelops`
- Worker entry point: `src/index.js`
- Static asset directory: `.` (the `IntelOps_Dashboard` project folder)
- Worker-first routing for `/api/*`

For a Git-connected Cloudflare deployment, configure the project root/build directory as `IntelOps_Dashboard` and use the Worker-with-assets configuration in `wrangler.jsonc`. Configure the required Worker secrets before testing API features. A static-only deployment configuration will not provide the Worker API endpoints.

For command-line deployment, install Node.js and Wrangler, authenticate with Cloudflare, set the required secrets, and run Wrangler from the `IntelOps_Dashboard` directory:

```bash
npx wrangler login
npx wrangler secret put VIRUSTOTAL_API_KEY
npx wrangler deploy
```

Only configure `GITHUB_TOKEN` and `INTEL_OPS_ADMIN_KEY` if the GitHub-backed Worker IOC routes are being used. Never paste real secret values into this README or commit them to the repository.

## Data Handling and Limitations

- The dashboard's inventory counts describe records in the loaded datasets; they are not counts of confirmed infections, successful attacks, or active compromises.
- Duplicate handling is based on IOC type and value. Values are compared without case sensitivity within the same type.
- The current CSV records do not consistently provide reliable per-record confidence scores or first-seen / last-seen timestamps. The dashboard displays unavailable values rather than inventing metadata.
- Threat Analytics visualises the loaded inventory; it does not perform predictive threat analysis or independently verify every IOC.
- IOC Lifecycle is an educational freshness guide. Automated first-seen / last-seen tracking, scheduled expiry, and lifecycle state updates are not implemented in the current dashboard.
- Website-added IOC entries are temporary in `sessionStorage`; they do not update the central GitHub CSV datasets.
- The Worker source includes GitHub-backed IOC management routes, but the current frontend IOC Explorer is not integrated with those routes.
- VirusTotal availability and results depend on the API, the submitted indicator, and the account's service limits.
- File-analysis upload and analysis retrieval should be described separately; the presence of a backend endpoint does not by itself prove that the complete workflow is exposed in the browser UI.
- IntelOps is an academic investigation-support project and is not a production-grade SOC or automated response platform.

## Security and Responsible Use

- Keep `VIRUSTOTAL_API_KEY`, `GITHUB_TOKEN`, and `INTEL_OPS_ADMIN_KEY` in Cloudflare Worker secrets or another appropriate secret manager.
- Never commit API keys, access tokens, passwords, or `.dev.vars` / `.env` files containing secrets.
- If a secret is accidentally committed, revoke or rotate it; deleting it from the latest file alone may not remove it from Git history.
- Do not upload confidential, personal, or proprietary files to VirusTotal unless you are authorised to share them and have reviewed the service's terms.
- Validate IOC context and source reliability before taking action. An IOC is an investigative clue, not proof of compromise.
- Do not automatically block every listed IOC. Consider freshness, corroborating evidence, and business impact.

## Project Structure

```text
IntelOps_Dashboard/
├── index.html
├── README.md
├── wrangler.jsonc
├── css/
│   └── style.css
├── js/
│   ├── app.js
│   ├── virustotal.js
│   └── seed-data.js
├── src/
│   └── index.js
└── datasets/
    ├── ips.csv
    ├── domains.csv
    └── hashes.csv
```

## Future Scope

Possible improvements for future versions include:

- Connect the IOC Explorer frontend to the protected GitHub-backed Worker routes so authorised changes can be persisted centrally.
- Add clearer role-based access and administrator workflows for IOC management.
- Implement reliable first-seen and last-seen metadata with configurable lifecycle tracking.
- Improve source attribution and confidence metadata for IOC records.
- Complete and test the browser workflow for retrieving uploaded-file analysis results.
- Add further verified threat-intelligence integrations where appropriate.
- Improve reporting, filtering, and investigation history.
- Add automated dataset validation and update workflows.

---

**IntelOps — Making IOC Investigation More Organised, Accessible and Understandable.**

Developed as an academic project for B.Voc Cybersecurity & Digital Forensics, University of Mumbai.
