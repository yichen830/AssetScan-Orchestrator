# Security Policy

AssetScan-Orchestrator is intended only for authorized internal security assessment, asset inventory, and defensive security review.

## Supported Scope

Security reports are in scope when they affect the tool itself, including:

- Unsafe command construction or argument handling.
- Accidental execution of destructive, intrusive, DoS, brute-force, or exploitation behavior.
- Leakage of scan targets, command output, logs, or report data beyond the local filesystem.
- Incorrect handling of `--dry-run`, command auditing, scan state, or resume behavior.

Findings about third-party tools orchestrated by this project, such as nmap, nuclei, or httpx, should be reported to those upstream projects unless this project invokes them unsafely.

## Reporting

Do not include real private targets, credentials, customer data, or exploit output in public issues. Open a private advisory on GitHub when available, or share a minimal reproduction using local test targets and `--dry-run`.

## Safety Boundary

This project must not add:

- Automatic exploitation, getshell, reverse shells, persistence, or payload delivery.
- Brute force, credential spraying, authentication bypass, or destructive POC execution.
- Data extraction from target systems beyond normal service banners and tool output.
- DoS/DDoS behavior or high-impact nuclei templates enabled by default.
