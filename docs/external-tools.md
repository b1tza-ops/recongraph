# External tool integration foundation

This first increment detects installed tools without launching them and imports existing FFUF JSON reports into ReconGraph's graph model. It does not execute scans or modify existing transforms. The desktop toolbar includes an External tools dialog.

The importer requires explicit matching scope, accepts only same-origin HTTP(S) observations, skips credential-bearing URLs and query strings, caps report size and result count, and marks observations unverified. An HTTP status is not proof of a vulnerability.

Python API: recongraph.external_tools.installed_tools(), import_ffuf(path, target), and apply_import(graph, target, result).

Use only reports from systems you own or are authorised to assess. Review imported data before sharing graph files. Future work includes additional report formats and testing on supported platforms.


## Command line

```sh
recongraph-cli external inventory
recongraph-cli external import-ffuf existing-report.json --target https://example.test -o graph.json
```

Configure an explicit authorised scope before importing. The resulting graph opens in the desktop application using its existing Open command. Optional `--graph` merges into an existing investigation; `--report` and `--csv` export the combined graph. No external tools are executed by these commands.

## Desktop workflow

1. Open **External tools** in the toolbar.
2. Review local tool availability.
3. Enter the authorised HTTP(S) origin and choose an existing FFUF JSON report.
4. Review the accepted/skipped counts. Imported observations merge into the current graph and can be undone or exported normally.

The dialog does not launch external binaries. The same scope and report validation rules as the CLI apply.

## Local import history

Completed CLI imports record aggregate counts and timestamps in a local SQLite database under the ReconGraph data directory. The latest 1000 entries are retained; URLs, report paths and report contents are not stored in this database. Desktop imports are also recorded after successful graph integration. The External tools dialog shows the latest 20 entries.

Use `recongraph-cli external history --limit 20` to view recent entries and `recongraph-cli external history --clear` to clear them. Clearing history does not delete saved investigations.

## Gobuster directory report import

Select Gobuster directory text in the desktop dialog, or use the CLI:

```sh
recongraph-cli external import-gobuster existing-report.txt --target https://example.test -o graph.json
```

The adapter recognises directory-mode text records containing a path and HTTP status, optionally followed by a size. Other formats and redirect annotations are skipped. The shared validation and history workflow applies to both adapters. This is offline import only.
