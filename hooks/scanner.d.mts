export type Severity = 'low' | 'medium' | 'high'
export type Verdict = 'clean' | 'review' | 'suspicious' | 'malicious'
export interface ScanFile { path: string; text: string }
export interface Finding {
  rule: string
  severity: Severity
  file: string
  line: number
  excerpt: string
  why: string
}
export interface Report { verdict: Verdict; findings: Finding[]; files: number }
export function scanFile(file: ScanFile): Finding[]
export function scan(files: ScanFile[]): Report
export function isBlocking(report: Report): boolean
