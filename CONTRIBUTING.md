# Contributing to dfir-mcp

Thank you for helping. New artifact parsers, bug reports with sample files and corrections to artifact interpretation are all welcome.

## Ground rules

1. **Evidence is read-only.** A parser must never write to, lock, or change the timestamps of the file it reads. Open SQLite with `mode=ro&immutable=1`; open everything else with `"rb"`.
2. **Every result carries `evidence` and `limitations`.** Use `evidence.evidence_block()` and write limitations that say what the artifact cannot prove, in plain language.
3. **Respect the jail.** Call `evidence.resolve()` and `evidence.check_allowed()` on every input path, and `evidence.output_path()` on every output path.
4. **Say what a timestamp means.** If an artifact's time is not the time of the activity (ShimCache, LNK target times), the result must say so.
5. **Test on real artifacts.** Use publicly distributed samples with a compatible licence and record their origin and SHA-256 in `tests/data/README.md`. Never commit artifacts from a real case.

## Adding a parser

1. Add a module under `src/dfir_mcp/` that returns a dict with `evidence`, your data and `limitations`.
2. Register an MCP tool in `server.py` and a CLI command in `cli.py`.
3. If the artifact has a magic number, add it to `MAGIC` in `evidence.py`.
4. If its events belong on a timeline, add a `timeline_rows()` generator and wire it into `timeline.py`.
5. Add tests, update the tools table in `README.md` and add a line to `CHANGELOG.md` under "Unreleased".

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

Pull requests run the same checks on Python 3.10, 3.12 and 3.13.
