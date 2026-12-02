# Security Policy

This repository is a defensive cybersecurity research prototype. Do not use it on systems you do not own or have explicit authorization to monitor.

## Sensitive data
Endpoint inventories, event text, hostnames, IP addresses, generated reports, SQLite databases, API tokens, and API keys must not be committed. The `.gitignore` excludes common runtime and secret files, but users are responsible for reviewing changes before every push.

## Reporting a vulnerability
Do not open a public issue containing credentials, private telemetry, or exploitable details about a real deployment. Contact the repository owner privately instead.

## Deployment note
The built-in HTTP server is intended for local development. Use TLS, proper secret storage, access controls, and credential rotation for any remote deployment.
