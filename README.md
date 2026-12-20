# agent-memory-guard

A deterministic safety gate for AI-agent long-term memory vaults.

Long-running agents (Claude Code, Codex, OpenClaw-style personal agents) keep
markdown notes — Obsidian-style vaults — that get reloaded into context days
or months later. That makes the vault an attack surface nobody audits:

- an API key pasted into a note in December is still there in March;
- a prompt-injection line copied from a web page becomes "trusted memory";
- invisible unicode hides instructions from the human reviewing the note;
- broken wikilinks quietly rot the knowledge graph the agent recalls from.

`agent-memory-guard` is the small, boring, stdlib-only gate in front of that
vault. No network, no telemetry, no LLM calls — every check is deterministic
and reproducible in CI.

## Commands

```bash
# Validate a note before it enters the vault
python3 agent_memory_guard.py --vault ./vault ingest new-note.md

# Search the vault, with 1-hop wikilink neighbours
python3 agent_memory_guard.py --vault ./vault recall "rate limit"

# Whole-vault audit: secrets, injection patterns, broken links (CI-friendly exit code)
python3 agent_memory_guard.py --vault ./vault audit

# Budgeted context pack for one task; retrieved memory is labelled DATA, not instruction
python3 agent_memory_guard.py --vault ./vault task-pack "寫一篇 Threads 貼文" --budget 3000
```

`ingest` blocks a note when it contains a secret-shaped string
(`api_key=...`, `sk-...`, Google API keys, private-key headers), a known
instruction-injection phrase (English and Traditional Chinese), invisible
unicode, or fewer than 2 wikilinks (orphan notes are how vaults turn into
landfills).

`task-pack` expands CJK queries into bigrams so natural Chinese task phrases
match notes, ranks by hit count, and truncates to a character budget so
recall cannot silently blow up the context window.

## Why deterministic?

Memory write/read gates are exactly where "the model said it looks fine"
fails: the content being checked is adversarial by construction. Regexes and
exit codes can be reviewed, diffed, and run on every commit. This tool is
the floor, not the ceiling — pair it with human review for anything the
patterns don't know about yet.

## Status

Extracted from a production personal-agent setup where it runs daily in
front of a multi-account content operation's second-brain vault. Issues and
pattern contributions (especially non-English injection phrases) welcome.

## License

MIT
