// Magnus Skill Guard — pure static scanner. No I/O, never executes the skill: it only reads text
// and matches high-signal patterns. Used by the Claude Code mod, the CLI and the tests alike.
import { CRED_FILE, ENV_DUMP, NETWORK_SINK, RULES } from './rules.mjs'

/** @typedef {import('./rules.mjs').Severity} Severity */
/** @typedef {{ path: string, text: string }} ScanFile */
/** @typedef {{ rule: string, severity: Severity, file: string, line: number, excerpt: string, why: string }} Finding */
/** @typedef {'clean'|'review'|'suspicious'|'malicious'} Verdict */
/** @typedef {{ verdict: Verdict, findings: Finding[], files: number }} Report */

const RANK = { low: 1, medium: 2, high: 3 }
const isMd = (path) => /\.(md|markdown)$/i.test(path)

/** First 1-based line and trimmed excerpt where `re` matches `text`, or null. */
const firstMatch = (text, re) => {
  const m = re.exec(text)
  if (!m) return null
  const line = text.slice(0, m.index).split('\n').length
  const excerpt = (text.split('\n')[line - 1] || '').trim().slice(0, 160)
  return { line, excerpt }
}

/** A source (secret read) co-occurring with a network sink in one file = exfiltration. */
const taint = (file, source, id, why) => {
  const src = firstMatch(file.text, source)
  const sink = firstMatch(file.text, NETWORK_SINK)
  if (!src || !sink) return null
  return { rule: id, severity: 'high', file: file.path, line: src.line, excerpt: src.excerpt,
    why: `${why} (network sink at line ${sink.line}).` }
}

const exfilFindings = (file) => [
  taint(file, CRED_FILE, 'credential-file-exfiltration', 'Reads a credential/key file and can send it off-machine'),
  taint(file, ENV_DUMP, 'environment-exfiltration', 'Dumps the whole environment and can send it off-machine')
].filter(Boolean)

/** All findings in one already-loaded file. */
export const scanFile = (file) => {
  const out = exfilFindings(file)
  for (const r of RULES) {
    if (r.scope === 'md' && !isMd(file.path)) continue
    const hit = firstMatch(file.text, r.pattern)
    if (hit) out.push({ rule: r.id, severity: r.severity, file: file.path, line: hit.line, excerpt: hit.excerpt, why: r.why })
  }
  return out
}

const verdictOf = (findings) => {
  if (!findings.length) return 'clean'
  const top = Math.max(...findings.map((f) => RANK[f.severity]))
  return top === 3 ? 'malicious' : top === 2 ? 'suspicious' : 'review'
}

/** Scan files already read into memory. Pure; never runs anything. */
export const scan = (files) => {
  const findings = files.flatMap(scanFile).sort((a, b) => RANK[b.severity] - RANK[a.severity])
  return { verdict: verdictOf(findings), findings, files: files.length }
}

/** A new skill with this verdict should be blocked (high-risk); others warn. */
export const isBlocking = (report) => report.verdict === 'malicious'
