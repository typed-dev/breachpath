# Contributing

Reports of false alarms and missed problems are the most useful contribution. Remove IP addresses, host names and secrets first.

## Run the tests

```bash
bash test/run.sh
```

You need Docker, Python 3 and Node.js 18.3 or later. The labs are privileged containers with no published ports; do not run them on a production host. Keep the reports with `KEEP_REPORTS=reports bash test/run.sh`.

## Add a check

1. Ask what path it belongs to. A setting that does not help an attacker get somewhere is probably a better fit for [Lynis](https://github.com/CISOfy/lynis).
2. Add it to `skills/breachpath/scripts/collect.sh` with `emit` or `verdict`.
3. Create the problem in the vulnerable mode of `lab/entrypoint.sh`, and a similar harmless case in the hardened mode.
4. Assert both in `test/run.sh`.
5. Describe what it gives an attacker in `references/chains.md` and the fix in `references/fixes.md`.

## Release

1. Set the same version in `package.json`, `.claude-plugin/plugin.json` and `collect.sh`, and describe it in `CHANGELOG.md`.
2. Publish a GitHub release with the tag `vX.Y.Z`. The `publish` workflow runs the tests and publishes to npm.

## Rules for the collector

- Read only. No temporary files, no package installs, no service changes.
- Print names, paths and counts, never secret values.
- Bash and tools present on a stock server. Optional tools must be checked with `have`.
- If a fact cannot be determined, emit `skip`, never `pass`.
- Put a timeout on anything that can hang or walk the disk.

By contributing you agree that your work is released under the [MIT License](LICENSE).
