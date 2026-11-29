# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [0.2.0] - 2026-11-30

### Added
- `registry_execution` tool and `execution` command: program-execution evidence from UserAssist (`NTUSER.DAT`), BAM and ShimCache (`SYSTEM`) and Amcache (`Amcache.hve`, with SHA-1). Each row names its artifact and the result states what each timestamp means.
- `registry_usb` tool and `usb` command: USB mass-storage devices from a `SYSTEM` hive with first-installed, last-connected and last-removed times.
- `lnk_info` tool and `lnk` command: Windows shortcut parsing (target path and times, volume serial, network share, origin machine) via LnkParse3.
- `file_info` now detects `.lnk` files.
- `build_timeline` now places UserAssist, BAM and Amcache rows on the timeline. ShimCache is left out on purpose because its time is a file modification time.
- Real public test artifacts for a Windows 10 `SYSTEM` hive, an `Amcache.hve` and the Microsoft MS-SHLLINK example shortcut.
- Ruff lint and a build check in CI; release workflow for PyPI; citation metadata; contributing, security and issue templates.

### Fixed
- The timeline CSV could be written outside `DFIR_MCP_ROOT`. Output paths are now jailed like inputs and must be new files in an existing folder.

## [0.1.0] - 2026-11-16

### Added
- First release: `file_info`, `evtx_summary`, `evtx_query`, `browser_history`, `registry_key`, `registry_autoruns`, `build_timeline`, as MCP tools and CLI commands.

[0.2.0]: https://github.com/ravirajsinhpadhiar/dfir-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ravirajsinhpadhiar/dfir-mcp/releases/tag/v0.1.0
