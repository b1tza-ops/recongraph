# External tool integration foundation

This first increment detects installed tools without launching them and imports existing FFUF JSON reports into ReconGraph's graph model. It does not execute scans, add a GUI tab, or modify existing transforms.

The importer requires explicit matching scope, accepts only same-origin HTTP(S) observations, skips credential-bearing URLs and query strings, caps report size and result count, and marks observations unverified. An HTTP status is not proof of a vulnerability.

Python API: recongraph.external_tools.installed_tools(), import_ffuf(path, target), and apply_import(graph, target, result).

Use only reports from systems you own or are authorised to assess. Review imported data before sharing graph files. Future work includes a graphical import workflow, CLI integration, additional report formats and testing on supported platforms.
