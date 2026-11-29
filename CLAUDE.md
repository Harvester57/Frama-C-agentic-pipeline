# Claude Code Instructions

See [`./AGENTS.md`](./AGENTS.md) for all canonical repository instructions (testing, Windows/PowerShell environment, generated-text guardrails, worktree hygiene, long-running pipeline runs, documentation layout, and troubleshooting).

## Claude Code Hooks

- **PreToolUse (`tools/block_heredoc_writes.py`):** blocks Bash/PowerShell commands that write a file through a heredoc or here-string. Always use the Write/Edit tools instead.
- **PostToolUse (`tools/check_generated_text.py`):** runs automatically on files touched by Write/Edit/Bash/PowerShell calls and flags control characters, CRLF in `.sh`/`.py`, literal `\n` in `.sh`, mangled ACSL builtins, and redefined imported test constants. Fix any hit, or add an intended hit to `tools/check_generated_text.allow` with a justification.

## Worktree Notes

- Cut worktrees from the current integration branch (`main` unless otherwise specified) and verify with `git merge-base` before dispatching subagents.
- Keep edits isolated in a worktree whenever a live pipeline run is active, and commit only your own changes.
