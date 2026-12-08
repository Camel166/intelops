# IntelOps – Offline IOC Dashboard

IntelOps is a browser-based educational Cyber Threat Intelligence (CTI) dashboard. It displays a bundled IOC snapshot and lets the presenter add and remove their own indicators. It does not connect to live feeds or external threat-intelligence APIs.

## Run the project

1. Extract the ZIP file.
2. Open the `IntelOps_Dashboard` folder.
3. Double-click `index.html`.
4. Use the left navigation to open **IOC Explorer**, **IOC Guide**, analytics, and reports.

No Python, terminal, installation, executable, or local server is required. The IOC inventory and manual-entry functions work from the local project files. The charts are drawn with built-in browser CSS and JavaScript, so the project does not need an internet connection.

## Add your own IOC records

1. Open **IOC Explorer**.
2. In **Add an IOC manually**, choose the indicator type.
3. Enter its value and optionally add a source or note.
4. Select **Add IOC**.
5. The application checks the format and prevents duplicate type/value pairs.
6. The dashboard totals, type distribution, category chart, and IOC table recalculate from the updated unique inventory.

You can remove a manually added record with its **Delete** button. Bundled snapshot records are protected from deletion. Export CSV downloads the currently filtered inventory.

### Supported IOC types

- IPv4 and IPv6 addresses
- Domain names
- HTTP/HTTPS URLs
- MD5 (32 hexadecimal characters)
- SHA1 (40 hexadecimal characters)
- SHA256 (64 hexadecimal characters)

## How the statistics are calculated

- **Total unique IOCs:** number of unique `(type, value)` pairs across bundled and manual records.
- **IP addresses:** IPv4 + IPv6 unique records.
- **Domains & URLs:** Domain + URL unique records.
- **File hashes:** MD5 + SHA1 + SHA256 unique records.
- **Charts:** use the same unique inventory and type/category counts as the summary cards.
- **Duplicate handling:** values are compared case-insensitively within the same type. The same text under different IOC types remains a separate record.

The figures are inventory counts, not a count of confirmed infections, attacks, or active threats.

## Where manual entries are stored

Manual entries are saved in the browser's local storage for the current browser profile. They remain after refreshing the page. They are not written back into the ZIP or CSV files and do not automatically move to another computer/browser. Export the inventory CSV to keep a copy. Clearing browser data can remove the saved manual entries.

## IOC basics: what, why, and response

An **Indicator of Compromise (IOC)** is an observable technical clue that may indicate malicious activity. Examples include a suspicious IP address, domain, URL, or file hash.

Ignoring a meaningful IOC can allow an attacker to retain access, steal information, spread malware, disrupt services, or increase recovery costs. A sensible response is to validate the indicator, search relevant logs and endpoints, correlate it with other evidence, contain confirmed threats using approved procedures, eradicate the cause, recover systems, and document the incident.

An IOC is a clue, not proof. Indicators can be stale, shared, reassigned, or incorrectly reported. Do not automatically block an IOC solely because it appears in a list; assess context and business impact first.

## Data limitations and honest presentation

- The bundled snapshot contains indicator type and value; it does not provide trustworthy per-record confidence or observation timestamps. The dashboard intentionally shows those fields as unavailable rather than fabricating values.
- Manual entries are labelled as manual and do not imply external verification.
- There is no live API integration, automatic reputation lookup, geolocation, or malware verdict.
- This is a local educational dashboard, not a production Security Operations Center (SOC) platform.

## Project structure

```text
IntelOps_Dashboard/
├── index.html
├── README.md
├── css/
│   └── style.css
├── js/
│   ├── seed-data.js
│   └── app.js
└── datasets/
    ├── domains.csv
    ├── ips.csv
    ├── hashes.csv
    └── all.csv
```

`seed-data.js` contains the deduplicated snapshot records so the project can run by double-clicking `index.html`. The CSV files are retained as the source dataset files for review and documentation.
