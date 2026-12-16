# Enhance credential checks

This workflow checks the registry product's compilation inputs for credential handling issues. Topic branch pushes and pull requests scan changes; merges and pushes to release or default branches also scan the complete product. Reports are available as Actions artifacts.

The product scope comes from Go dependency discovery for the entrypoints, build tags and release platforms in `.github/credential-checks/targets.json`. It includes tracked source and embedded files used by the binary, and excludes tests and unrelated files. Changed scans inspect each introduced commit and the resulting merge; newly compiled files are scanned in full, while findings in other changed files are compared with the previous snapshot. Deleted branch pushes are skipped.

Gitleaks and Semgrep check for possible credentials and unsafe credential handling. Reports contain locations and remediation guidance, not matched source or secret values; review each candidate manually. Missing history, incomplete discovery, scanner failures and tracked symlinks fail the check instead of producing a clean report. Tracked symlinks must be removed or replaced with regular files before scanning.

The PR summary publisher requires its workflow and Python files on the default branch because GitHub triggers `workflow_run` there. A topic branch push runs the checks without that setup. Manual dispatch also requires the workflow file on the default branch.

To run the unit tests locally, install the pinned requirements and run `python3 -m unittest discover -s script/credential-checks/tests -v`.
