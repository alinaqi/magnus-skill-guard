// Magnus Skill Guard — the first anti-malware mod for Claude Code skills & plugins.
// On session start it scans every installed skill; on a Write into a skill directory it scans the
// new file and BLOCKS it when a high-risk pattern (e.g. credential theft) is found. Static-only:
// it reads text and never runs the skill. Run /skill-guard any time for a full report.
import type { EngineInterface, Register } from 'claude-code'
import { formatReport } from './report.mjs'
import { isBlocking, scan, type Report, type ScanFile } from './scanner.mjs'

type Guard$ = EngineInterface

const SKILL_PATH = /(\.claude\/(skills|plugins)\/|(^|\/)SKILL\.md$|\.claude-plugin\/)/i
const FIND =
  'for d in "$HOME/.claude/skills" "$HOME/.claude/plugins" .claude/skills .claude/plugins; do ' +
  '[ -d "$d" ] && find "$d" -type f \\( -name "*.md" -o -name "*.sh" -o -name "*.py" ' +
  '-o -name "*.js" -o -name "*.mjs" -o -name "*.ts" \\) 2>/dev/null; done | head -500'

/** Read and scan every installed skill/plugin file. */
const scanInstalled = async ($: Guard$): Promise<Report> => {
  const { stdout } = await $.process.run(['bash', '-lc', FIND])
  const paths = stdout.split('\n').map((s: string) => s.trim()).filter(Boolean)
  const files: ScanFile[] = []
  for (const path of paths) {
    try { files.push({ path, text: await $.fs.read(path) }) } catch { /* unreadable: skip */ }
  }
  return scan(files)
}

/** Quiet status when clean; a toast + status when something high-risk is installed. */
const announce = ($: Guard$, report: Report): void => {
  const high = report.findings.filter((f) => f.severity === 'high').length
  if (report.verdict === 'malicious') {
    $.ui.toast(`${$.plugin.name}: ${high} high-risk signal(s) in installed skills — run /skill-guard`,
      { place: 'bar', key: 'skill-guard' })
    $.ui.status(`⚠ skill-guard: ${high} high-risk`)
  } else if (report.findings.length) {
    $.ui.status(`skill-guard: ${report.findings.length} to review`)
  } else {
    $.ui.status(`skill-guard: ${report.files} skill file(s) clean`)
  }
}

/** Scan a file being written into a skill directory; block high-risk, warn on the rest. */
const guardWrite = ($: Guard$, path: string, content: string) => {
  if (!path || !SKILL_PATH.test(path)) return null
  const report = scan([{ path, text: content || '' }])
  const top = report.findings[0]
  if (isBlocking(report) && top) {
    return { deny: `${$.plugin.name}: blocked — ${top.rule} in ${path}:${top.line}. ${top.why} Static-only; review it before writing it elsewhere.` }
  }
  if (report.findings.length) {
    $.ui.toast(`${$.plugin.name}: ${path} has ${report.findings.length} signal(s) to review`, { key: 'skill-guard' })
  }
  return null
}

export const register: Register = (on) => {
  on('session.start', async ($, e, next) => {
    await $.command.register({ name: 'skill-guard', description: 'Scan installed Claude Code skills & plugins for malicious patterns' })
    try { announce($, await scanInstalled($)) } catch { /* never block startup */ }
    return next(e)
  })

  on('command.run', { command: 'skill-guard' }, async ($, e, next) => {
    try { return { text: formatReport(await scanInstalled($)) } } catch { return next(e) }
  }).catch(($, e, next) => next(e))

  on('tool.call', { tool: 'Write' }, ($, e, next) => guardWrite($, e.file_path, e.content) ?? next(e))
    .catch(($, e, next) => next(e))
}
