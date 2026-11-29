# Agent instructions

## Running the tests

Always run the Python tests in parallel with pytest-xdist, from the repository root:

```powershell
# Windows (PowerShell)
$env:PYTHONIOENCODING="utf-8"
python -m pytest tests -n auto
```

```bash
# Linux / macOS
python3 -m pytest tests -n auto
```

- Add `-n auto` to every run of more than a single test, including runs filtered by file, `-k` or `-m`.
- Use `-n 0` only to debug one failing test, or to check whether a failure appears only in parallel.
- With `FRAMAC_DOCKER_TESTS=1`, cap the workers (`-n 4`): each worker starts its own containers.
- Tests write only under `tmp_path`, never into the repository, so they stay safe to run in parallel.
- Run `ruff check scripts tests`, `ruff format --check scripts tests`, and `mypy scripts tests` before committing.
- New test modules must not redefine shared module-level constants imported from another module (for example `TREE`). Check for name collisions first.
- Known flaky tests: the concurrency/run-lock tests. Rerun once before investigating.

See [`./tests/README.md`](./tests/README.md) for the other variants and [`./skills/python-testing/SKILL.md`](./skills/python-testing/SKILL.md) for test conventions.

## Shell & Windows environment

- On Windows, prefer PowerShell for Docker and long-running commands, because Git Bash hits fork errors under load.
- When generating files from Python, open them with `newline='\n'` so files are written with LF, not CRLF.
- When matching container mount paths, normalize slashes rather than hand-escaping backslashes.
- Symlinks may not work on Windows; check before relying on them.

## Generated-text guardrails

- Write and change files with your file-writing/editing tools only, never through a shell heredoc (`cat <<EOF`) or PowerShell here-string: the shell rewrites ACSL backslashes (`\result`, `\valid_read`), `\n` and line endings.
- Pass commit messages via a file: write `msg.txt`, then `git commit -F msg.txt`. Do not pipe messages through PowerShell.
- Run `python tools/check_generated_text.py` (whole repo, or the files you changed) before committing. It flags control characters, CRLF in `.sh`/`.py`, literal `\n` in `.sh`, mangled or backslash-less ACSL builtins, and test constants redefined from an imported module. Intended hits go in `tools/check_generated_text.allow` with a justification.

## Worktrees & parallel agents

- Cut agent worktrees from the current integration branch (typically `main`), never from an old commit. Confirm with `git merge-base` before dispatching.
- When a live pipeline run is in progress, make code changes in an isolated worktree. Do not touch the run's working tree or containers.
- Before merging, dry-run in a scratch worktree. After merging, delete only branches that are fully merged.
- Commit only your own changes; other sessions may have uncommitted work in the same tree.

## Long-running pipeline runs

- Set an explicit timeout on every fuzz, Eva, or prover step.
- Before blaming a slow phase, check what is actually running (leases, locks, container state).
- Record every pipeline bug you hit in [`./docs/troubleshooting/`](./docs/troubleshooting/README.md).

## Documentation layout (`docs/`)

Read [`./docs/AGENTS.md`](./docs/AGENTS.md) before adding, moving, or linking Markdown files under [`./docs/`](./docs/README.md). Keep `docs/` root free of loose files (`README.md`, `AGENTS.md`, and category subdirectories only), use explicit `./` or `../` relative links, and run `python -m pytest tests/test_docs_structure.py -n auto` after documentation changes.

## Recording pipeline bugs in `docs/troubleshooting/`

Whenever you hit a bug, gap or workaround in the pipeline itself while running or developing it (a script, a generator, a gate, the wrapper, a skill or brief that is wrong or incomplete), write it into the thematic sub-documents under [`./docs/troubleshooting/`](./docs/troubleshooting/README.md) **in the same session**, so the maintainers can inspect and correct it later. Read [`./docs/troubleshooting/AGENTS.md`](./docs/troubleshooting/AGENTS.md) for how to update the folder. This applies to every agent: the parent, forks, subagents and anyone working a target run. Do not leave it only in chat or in a progress report.

- **Where:** the thematic sub-document matching the component or phase (see the routing table in [`./docs/troubleshooting/AGENTS.md`](./docs/troubleshooting/AGENTS.md)), as a `### Symptom: ...` entry with **Cause:** and **Fix:** bullets, in the format of the neighbouring entries. Update an existing entry instead of adding a duplicate.
- **What to include:** the exact error text or gate message, the target and run that showed it, the root cause once you have diagnosed it (open the logs first; do not guess), and the workaround you used.
- **Status:** say whether the pipeline bug is **fixed** (name the file and the change; mention it is uncommitted if it is) or **open** (mark it `**Open pipeline bug:**` so it is easy to find). A target-side issue (for example a CRLF checkout) is a troubleshooting entry too, but say it is not a pipeline defect.
- **Do not silently work around it:** if you change pipeline code to get past it, say so in the entry and in your report to the user. If you only worked around it in the run directory, the entry must say the pipeline still has the defect.
- Subagents that cannot edit shared documents (a scratch overlay) put the entry in their result instead, and the parent adds it before the run ends.
