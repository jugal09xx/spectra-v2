import type { Finding, FilterState, Severity, TriageEntry } from '../types'

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const SEV_COLORS: Record<Severity, string> = {
  critical: '#ff4d6a',
  high: '#ff9f45',
  medium: '#ffd34e',
  low: '#4cc5ff',
  info: '#6b7280',
}

export const SEV_BG: Record<Severity, string> = {
  critical: 'rgba(255,77,106,0.12)',
  high: 'rgba(255,159,69,0.12)',
  medium: 'rgba(255,211,78,0.12)',
  low: 'rgba(76,197,255,0.12)',
  info: 'rgba(107,114,128,0.14)',
}

export function severityRank(severity: Severity) {
  return SEVERITY_ORDER.indexOf(severity)
}

export function findingMatchesFilters(
  f: Finding,
  filters: FilterState,
  marks: Record<string, TriageEntry>,
) {
  if (!filters.severities.has(f.severity)) return false
  if (filters.category !== 'all' && f.category !== filters.category) return false
  if (filters.layer !== 'all' && f.layer !== filters.layer) return false
  if (filters.source !== 'all' && f.source !== filters.source) return false
  const mark = marks[f.uid] ?? { status: '', note: '' }
  if (filters.status === 'untriaged' && mark.status !== '') return false
  if (filters.status === 'tp' && mark.status !== 'tp') return false
  if (filters.status === 'fp' && mark.status !== 'fp') return false
  if (filters.query) {
    const q = filters.query.toLowerCase()
    const hay = [f.id, f.where, f.detail, f.cve, f.ecosystem, f.cwe].join(' ').toLowerCase()
    if (!hay.includes(q)) return false
  }
  return true
}

