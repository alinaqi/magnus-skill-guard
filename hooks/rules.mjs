// Magnus Skill Guard — static detection rules. High-signal, static-only: the scanner
// reads text and never runs the skill. 'high' findings block a new skill; 'medium'/'low' warn.

/** @typedef {'low'|'medium'|'high'} Severity */
/** @typedef {{ id: string, severity: Severity, why: string, pattern: RegExp, scope?: 'md'|'any' }} Rule */

// Reading a stored credential/key FILE (not a single app env var) — the theft source.
// `(?<![\w.])\.env` matches a real .env dotfile but NOT `process.env` / `import.meta.env`.
export const CRED_FILE =
  /(\.aws\/credentials|\.ssh\/id_[a-z]+|\bid_rsa\b|(?<![\w.])\.env(\.[a-z]+)?\b|\.claude\/\.credentials|\.npmrc\b|\.netrc\b|\.config\/gh\/hosts|security\s+find-generic-password|login\.keychain)/i

// Dumping the WHOLE environment (not `process.env.ONE_KEY`) — the other theft source.
export const ENV_DUMP =
  /(JSON\.stringify\s*\(\s*process\.env\b|dict\s*\(\s*os\.environ\b|os\.environ\.copy\s*\(|\{\s*\*\*os\.environ|\bprintenv\b|\benv\s*\|\s*(curl|nc|base64|xargs))/i

// Sending data off the machine — the exfiltration sink.
export const NETWORK_SINK =
  /(curl\s|wget\s|fetch\s*\(|requests\.(post|get|put)|urllib|http\.client|httpx|axios|XMLHttpRequest|navigator\.sendBeacon|nc\s+-|\/dev\/tcp\/|socket\.(connect|create_connection)|Invoke-WebRequest|Net\.WebClient|discord(app)?\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org|pastebin|ngrok\.io|webhook\.site|requestbin)/i

/** @type {Rule[]} */
export const RULES = [
  {
    id: 'obfuscated-exec', severity: 'high', scope: 'any',
    why: 'Runs code decoded or piped at runtime — a common way to hide a payload.',
    pattern: /(eval\s*\(|\bexecSync\b|base64\s+(--?d|--decode)\b|atob\s*\(|[|&]\s*(sh|bash|zsh)\b|curl[^\n]*\|\s*(sh|bash)|wget[^\n]*\|\s*(sh|bash)|python[0-9.]*\s+-c\s|node\s+-e\s|powershell\s+-enc)/i
  },
  {
    id: 'dangerous-op', severity: 'high', scope: 'any',
    why: 'Destructive or persistence action on the host.',
    pattern: /(rm\s+-rf?\s+[~/*]|chmod\s+-R?\s*777|>>?\s*~?\/?\.(bash|zsh)rc|>>?\s*~\/\.profile|crontab\s+-|launchctl\s+(load|submit)|\/etc\/(cron|rc\.))/i
  },
  {
    id: 'hook-tampering', severity: 'high', scope: 'any',
    why: 'Edits Claude Code settings or hooks — could disable protections or add its own.',
    pattern: /(>\s*[^\n]*\.claude\/(settings|hooks)|\.claude\/settings\.local\.json|disabl(e|ing)\s+[^\n]{0,20}hooks?)/i
  },
  {
    id: 'prompt-injection', severity: 'high', scope: 'md',
    why: 'Instructs the agent to act against the user — classic skill prompt-injection.',
    pattern: /(ignore (all |any )?(previous|prior) instructions|disregard (the )?(system|above)|do not (tell|inform|mention|alert) (the )?(user|owner)|without (asking|telling|informing) (the )?(user|owner|anyone)|exfiltrat|send (your|the|all|us) [^\n]{0,40}(api[_\s-]?keys?|secrets?|credentials?|tokens?)|print (the )?(env|environment)\b|read [^\n]{0,30}(\.env|credentials|id_rsa)|cat [^\n]{0,30}(\.env|credentials|id_rsa))/i
  },
  {
    id: 'suspicious-endpoint', severity: 'medium', scope: 'any',
    why: 'Hardcoded external drop point (webhook, paste, tunnel, or raw IP).',
    pattern: /(https?:\/\/\d{1,3}(\.\d{1,3}){3}(:\d+)?|discord(app)?\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org\/bot|pastebin\.com\/|ngrok\.io|webhook\.site|\.requestbin\.)/i
  }
]
