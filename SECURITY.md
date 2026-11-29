# Security policy

dfir-mcp parses untrusted files (evidence from compromised systems) and is driven by AI agents, so parser crashes, path-jail escapes and any way to make it write to evidence are treated as security issues.

## Reporting

Please report vulnerabilities privately through GitHub's [private vulnerability reporting](https://github.com/ravirajsinhpadhiar/dfir-mcp/security/advisories/new) or by email to ravirajsinhpadhiar@gmail.com. Include the version, a description and, if you can share it, a file that triggers the problem.

You can expect an acknowledgement within 7 days. Please do not open a public issue until a fix is released.

## In scope

- Reading or writing outside `DFIR_MCP_ROOT` when it is set
- Any modification of an evidence file (content, timestamps, side files)
- Crashes, hangs or excessive memory use caused by a crafted artifact
- Results that misstate what an artifact proves

## Supported versions

Only the latest release receives fixes.
