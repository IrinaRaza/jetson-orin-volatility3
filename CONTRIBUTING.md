# Contributing

Thank you for helping. Bug reports, symbol tables for other Jetson kernels, fixes and new plugins
are welcome.

## Evidence-handling rules (read first)

Memory images hold the private data of whoever used the device. These rules apply to every issue,
pull request and commit:

1. **Never commit or attach memory images** (`*.lime`, `*.raw`, `*.mem`, `*.vmem`, `*.dmp`, …) or
   any part of one. Pass images to `vol` by path; never copy them into the repository.
2. **Never commit plugin outputs.** CSVs, buffer dumps, PFN lists, process lists, command lines,
   environment variables and logs can hold personal data. Write them to the git-ignored `work/`
   directory (`vol -o work/<run> …`) or outside the repository.
3. **No personal data, credentials or chat contents** in code, tests, docs or examples.
4. **Tests use synthetic data only.** The test suite builds its own page tables and a small
   synthetic image; a new test must not need a real image.
5. **Claims about correctness need evidence.** A plugin is called validated only after a comparison
   with ground truth or reference bytes against criteria fixed beforehand (see
   [docs/validation.md](docs/validation.md)); otherwise use the weaker labels of the README
   (partly validated, plausibility-checked, runs-not-validated, experimental). Report counts, not
   contents.

## Development setup

```sh
python3 -m venv .venv
.venv/bin/pip install volatility3==2.28.2 pytest
.venv/bin/python -m pytest -q tests
```

Volatility 3 2.28.2 is the tested version. The CI runs the tests on Python 3.11, 3.12 and 3.14.
If you change a symbol table, regenerate the index (`tools/isf/banner_index.py --base-url …`, see
[docs/symbol-index.md](docs/symbol-index.md)); a test checks that it is up to date. New rule-set
presets go in `plugins/jetson/presets/` and must start with a comment header
([docs/presets.md](docs/presets.md)).

## Pull requests

* Keep changes focused, and add or update tests in `tests/`.
* Run `pytest` before opening the pull request.
* Plugin changes that alter output: say which images you ran them on (kernel banner, image size)
  and what changed, in counts.
* By contributing you agree that your contribution is licensed under the Volatility Software
  License v1.0 ([LICENSE](LICENSE)), like the rest of the code.

## Symbol tables for another kernel

Follow [docs/build-your-own-symbols.md](docs/build-your-own-symbols.md). In the pull request, give
the full kernel banner, the L4T release and package versions, and the route you used. Name files
`jetson-orin-<release>[-dwarf|-nvmap-dwarf|-nvgpu-dwarf].json.xz`. Two kernel ISFs with the same
banner must not both be in `symbols/`.
