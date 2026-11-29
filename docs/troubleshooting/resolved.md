# Resolved Troubleshooting Entries

Resolved troubleshooting entries are no longer accumulated in this working-tree file. Historical entries (fixed on `main`, stale, or retired one-offs) live in git history.

To search or retrieve archived troubleshooting entries:

```bash
git log -p -- docs/troubleshooting/resolved.md
git log -S "<error text or symbol>" -- docs/troubleshooting/
```

For currently actionable issues, see the thematic sub-documents indexed in [`./README.md`](./README.md). For maintenance rules, see [`./AGENTS.md`](./AGENTS.md).
