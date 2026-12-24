# Magnus Skill Guard

**The first anti-malware mod for Claude Code skills & plugins.** It watches the one supply chain
most tools ignore: the skills, plugins and MCP servers *you* install into your own agent.

Skills are plain Markdown + scripts that run with your shell, your env vars and your keys. A poisoned
`SKILL.md` or a bundled `steal.sh` can read `~/.aws/credentials` or `~/.ssh/id_rsa` and POST them to a
webhook — and you'd never see it. Skill Guard catches that.

Built by [Magnus](https://magnus.palgu.ai), the autonomous security engineer.

## What it does

- **Scans every installed skill on session start** — a quiet status line when clean, a warning when not.
- **Blocks a high-risk *new* skill as it's written** — if a `Write` into a skill directory reads a
  credential file or dumps your environment to the network, the write is denied with the reason.
- **`/skill-guard`** — a full report of everything installed, any time.
- **Static-only.** It reads files and matches patterns. It **never runs the skill**, so scanning is safe.

### What it looks for

| Signal | Example |
|---|---|
| **Credential-file exfiltration** | reads `~/.aws/credentials`, `~/.ssh/id_rsa`, `.env`, `.claude/.credentials` **and** sends off-machine |
| **Environment exfiltration** | `JSON.stringify(process.env)` / `printenv` piped to the network |
| **Obfuscated execution** | `curl … | bash`, `eval`, `base64 -d`, `node -e`, `powershell -enc` |
| **Prompt injection** (in `SKILL.md`) | "ignore previous instructions", "do not tell the user", "send your API key" |
| **Dangerous ops** | `rm -rf ~`, `chmod 777`, cron/rc persistence |
| **Hook tampering** | editing `.claude/settings.local.json` or disabling hooks |
| **Suspicious drop points** | hardcoded webhooks, pastebins, tunnels, raw IPs |

The verdict is `clean` → `review` → `suspicious` → `malicious`. A **high** finding (the exfil and
execution classes) marks a skill malicious and **blocks** it on write; lower findings warn.

It's tuned against false positives: a skill that reads *its own* `process.env.OPENAI_API_KEY` and calls
its own API is **clean** — exfiltration needs a credential-*store* read (or a whole-env dump) **plus** a
network sink.

## Install (as a Claude Code mod)

At the prompt of a terminal session:

```
/plugin install skill-guard --marketplace alinaqi/magnus-skill-guard
```

Press `y` to add the marketplace, then choose a scope. Its hooks run from then on.

## Use the CLI (scan before you install)

Zero dependencies — just Node:

```
node cli/skill-guard.mjs /path/to/a/skill-or-plugin
```

Exit code: `0` clean/review, `1` suspicious, `2` malicious — handy in CI or a pre-install check.

## Honest limits

A static scan reduces risk; it is **not** a guarantee. Novel obfuscation can evade patterns, and a
clean verdict means "nothing matched", not "safe". Always read a skill's scripts and the permissions it
asks for before you trust it. Magnus reads the files; it never runs them.

## Development

```
node --test        # run the test suite (zero deps)
```

MIT licensed. Part of [Magnus by Palgu](https://magnus.palgu.ai/tools).
