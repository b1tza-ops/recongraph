# External tools and defensive assessments

ReconGraph inventories external binaries on PATH and imports saved reports through a shared adapter registry. The desktop application and CLI can import reports on machines where the original tool is absent. The registry provides offline report capabilities and does not launch external binaries.

| Tool | Supported format |
| --- | --- |
| FFUF | JSON with a top-level `results` array containing `url` and `status` |
| Gobuster | Directory-mode text (v2/v3): path or full URL (`-e`), HTTP status, optional size and redirect (`[--> …]`) |
| Nmap, WhatWeb, testssl.sh, Trivy, Gitleaks | PATH inventory |

## Import a report

1. In **Settings**, add the authorised domain, IP address, or CIDR to scope. For the CLI, use the same settings or set the `RECONGRAPH_SCOPE` environment variable.
2. In **External tools**, enter the HTTP(S) origin, select the report format, and choose a saved report. The desktop displays import progress and accepts cancellation before the parsed observations are added to the graph.
3. Review the counts of accepted, skipped, and duplicate records. The imported URLs are marked as unverified observations. Use the graph’s **Undo** action to revert the graph changes from an import.

```sh
recongraph-cli external inventory --details
RECONGRAPH_SCOPE=example.test recongraph-cli external import-ffuf report.json --target https://example.test -o investigation.json --progress
RECONGRAPH_SCOPE=example.test recongraph-cli external import-gobuster report.txt --target https://example.test -o investigation.json
```

Use `--graph saved.json` to import into a saved investigation, `--report review.html` for a combined HTML report, or `--csv entities.csv` to export entities. Use Ctrl+C during CLI parsing to cancel before graph output. The app checks scheme, host, and effective port against the target origin, and also checks each URL against configured scope. It skips credential-bearing URLs, query strings, fragments, malformed entries, and full URLs on a different origin. Redirect targets (Gobuster `[--> …]`, FFUF `redirectlocation`) are kept only as a `redirect` property on the observed path, never imported as entities, so a redirect to another site never enters the graph. Response size and content type are kept as properties too. Reports are capped at 10 MiB and 10,000 records. HTTP response status alone cannot establish a vulnerability.

## Replay a local lab report

```sh
recongraph-cli external replay-lab ffuf -o ffuf-lab.json
recongraph-cli external replay-lab gobuster -o gobuster-lab.json
```

These commands pass bundled synthetic reports through the same adapters and validation against a fixed `workstation.test` scope. They work offline and generate a standalone graph that can be opened in the desktop app. Replay entries are excluded from import history.

## Dashboard and history

Open **Dashboard** to see defensive finding categories and affected-entity counts for the current graph, including entities inside collapsed groups. The dashboard counts unverified import observations separately and suggests remediation for finding categories supported by graph evidence. The same entity can contribute to several categories.

Choose **Save assessment snapshot** to retain the displayed entity and finding counts. **Local assessment history** shows saved snapshots alongside completed imports and totals by tool. The SQLite database is stored in the ReconGraph data directory (`$XDG_DATA_HOME/recongraph` or `~/.local/share/recongraph` on Linux). It keeps up to 1,000 snapshots and 1,000 completed imports. Snapshot records contain the save time and counts. Import records contain the import time, tool, accepted count, skipped count, and duplicate count. Both exclude target URLs, paths, notes, and report contents. Clearing the import log leaves saved assessments and graph files available.

```sh
recongraph-cli external history --limit 20
recongraph-cli external history --clear
recongraph-cli assessment investigation.json
recongraph-cli assessment investigation.json --save
```

## AI-assisted remediation

Expand **AI analysis brief** in the dashboard to review and copy the brief. It includes category names and aggregate counts. It excludes graph identifiers, URLs, report text, notes, and credentials. The CLI can print the same brief or submit it to Ollama over a fixed loopback address.

```sh
recongraph-cli assessment investigation.json --brief
recongraph-cli assessment investigation.json --local-model llama3.2
```

For the second command, start [Ollama](https://docs.ollama.com/api/generate) and choose a model already installed locally. To keep inference local as well as the API connection, choose a local model and configure that Ollama instance for local-only operation. ReconGraph displays generated advice as text for analyst review.

## Adding an adapter

In `recongraph/external_tools.py`, define a `ReportFormat` with a label, a desktop file filter, a parser, and a small synthetic replay fixture. Register it on a `Tool` in the catalog. The parser returns observation rows or skipped-record markers. Shared import code handles scope, origin, limits, progress, deduplication, and graph provenance. Registry entries supply the CLI choices, inventory view, and desktop report picker. Add tests for malformed inputs, cross-origin rows, result limits, and fixture replay.
