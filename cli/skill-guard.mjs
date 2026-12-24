#!/usr/bin/env node
// Magnus Skill Guard CLI — scan a skill, plugin, MCP server or any folder for malicious patterns
// before you install it. Static-only: it reads files and never runs the scanned code.
//   node bin/skill-guard.mjs <path>        exit 0 clean/review, 1 suspicious, 2 malicious
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { extname, join } from 'node:path'
import { scan, isBlocking } from '../hooks/scanner.mjs'
import { formatReport } from '../hooks/report.mjs'

const TEXT = new Set(['.md', '.markdown', '.sh', '.bash', '.zsh', '.js', '.mjs', '.cjs',
  '.ts', '.tsx', '.py', '.rb', '.pl', '.ps1', '.json', '.yaml', '.yml', '.toml', '.txt', ''])
const MAX_BYTES = 512 * 1024
const SKIP = new Set(['node_modules', '.git', 'dist', 'build', '.venv'])

/** @param {string} p @param {string[]} out */
const walk = (p, out = []) => {
  const st = statSync(p)
  if (st.isDirectory()) {
    for (const e of readdirSync(p)) if (!SKIP.has(e)) walk(join(p, e), out)
    return out
  }
  if (TEXT.has(extname(p).toLowerCase()) && st.size <= MAX_BYTES) out.push(p)
  return out
}

const read = (path) => { try { return readFileSync(path, 'utf8') } catch { return null } }

const main = () => {
  const root = process.argv[2]
  if (!root) { console.error('usage: skill-guard <path-to-skill-or-folder>'); process.exit(64) }
  const files = walk(root).map((path) => ({ path, text: read(path) })).filter((f) => f.text != null)
  const report = scan(files)
  console.log(formatReport(report))
  process.exit(isBlocking(report) ? 2 : report.verdict === 'suspicious' ? 1 : 0)
}

main()
