// Shared human-readable report formatter — used by the CLI and the mod's /skill-guard command.
/** @typedef {import('./scanner.mjs').Report} Report */

const ICON = { high: '■', medium: '▲', low: '·' }

/** @param {Report} report @param {string} [title] */
export const formatReport = (report, title = 'Magnus Skill Guard') => {
  const head = `${title} — ${report.files} file(s) scanned, static-only`
  if (!report.findings.length) {
    return `${head}\n✓ Clean — no malicious patterns found. A static check is not a guarantee.`
  }
  const body = report.findings.map(
    (f) => `${ICON[f.severity] || '·'} [${f.severity}] ${f.rule} — ${f.file}:${f.line}\n    ${f.why}\n    ${f.excerpt}`
  )
  return [`${head}`, `Verdict: ${report.verdict.toUpperCase()}`, '', ...body, '',
    'Magnus read the files, never ran the skill. Review before you trust it.'].join('\n')
}
