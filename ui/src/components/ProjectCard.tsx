import { ChevronDown, ChevronRight, Cpu, Layers, Loader2 } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { api } from '../api/client'
import { useFilterStore } from '../stores/filterStore'
import { useTriageStore } from '../stores/triageStore'
import type { Category, Finding, Project, ProjectSummary, Severity } from '../types'
import { findingMatchesFilters, SEV_COLORS, SEVERITY_ORDER, severityRank } from '../utils/severity'
import { FindingCard } from './FindingCard'

const tabs: { key: Category; label: string }[] = [
  { key: 'vulns', label: 'Vulns' },
  { key: 'sast', label: 'SAST' },
  { key: 'secrets', label: 'Secrets' },
]

function riskClass(score: number) {
  if (score >= 100) return 'text-sev-critical'
  if (score >= 25) return 'text-sev-high'
  if (score >= 5) return 'text-sev-medium'
  return 'text-muted'
}

function SeverityMini({ breakdown }: { breakdown: Record<Severity, number> }) {
  const total = SEVERITY_ORDER.reduce((sum, sev) => sum + (breakdown[sev] ?? 0), 0)
  return (
    <div className="flex h-2 w-28 overflow-hidden rounded bg-panel2">
      {SEVERITY_ORDER.map((sev) => {
        const width = total ? `${Math.max((breakdown[sev] / total) * 100, breakdown[sev] ? 4 : 0)}%` : '0%'
        return <div key={sev} style={{ width, backgroundColor: SEV_COLORS[sev] }} />
      })}
    </div>
  )
}

function ToolChips({ tools }: { tools: ProjectSummary['tools_ran'] }) {
  return (
    <div className="flex flex-wrap gap-2 border-t border-border pt-3">
      {Object.entries(tools).map(([tool, ran]) => (
        <span
          key={tool}
          className={`rounded border px-2 py-1 text-xs ${ran ? 'border-ok/40 bg-ok/10 text-ok' : 'border-border bg-panel2 text-muted'}`}
        >
          {tool.replace('_', ' ')}
        </span>
      ))}
    </div>
  )
}

export function ProjectCard({ projectSummary }: { projectSummary: ProjectSummary }) {
  const [expanded, setExpanded] = useState(false)
  const [project, setProject] = useState<Project | null>(null)
  const [loading, setLoading] = useState(false)
  const [tab, setTab] = useState<Category>('vulns')
  const filters = useFilterStore()
  const marks = useTriageStore((state) => state.marks)

  useEffect(() => {
    if (!expanded || project || loading) return
    setLoading(true)
    api
      .getProject(projectSummary.name)
      .then(setProject)
      .finally(() => setLoading(false))
  }, [expanded, loading, project, projectSummary.name])

  const visibleFindings = useMemo(() => {
    const rows: Finding[] = project?.findings[tab] ?? []
    return rows
      .filter((finding) => findingMatchesFilters(finding, filters, marks))
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.id.localeCompare(b.id))
  }, [filters, marks, project, tab])

  const counts = project?.counts ?? projectSummary.counts
  const Icon = expanded ? ChevronDown : ChevronRight

  return (
    <article className="rounded border border-border bg-panel shadow-panel">
      <button
        type="button"
        onClick={() => setExpanded((value) => !value)}
        className="grid w-full grid-cols-[auto_1fr] items-center gap-3 px-4 py-4 text-left transition hover:bg-panel2/70 md:grid-cols-[auto_1fr_auto_auto_auto]"
      >
        <Icon className="h-5 w-5 text-muted" aria-hidden />
        <div className="min-w-0">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <h2 className="truncate text-base font-semibold text-ink">{projectSummary.name}</h2>
            <span className="rounded border border-border bg-panel2 px-2 py-0.5 text-xs text-muted">{projectSummary.repo_type}</span>
            <span className="rounded border border-border bg-panel2 px-2 py-0.5 text-xs text-muted">{projectSummary.scan_method}</span>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-3 text-xs text-muted">
            <span className="inline-flex items-center gap-1">
              <Cpu className="h-3.5 w-3.5" aria-hidden />
              {projectSummary.components.toLocaleString()} components
            </span>
            <span className="inline-flex items-center gap-1">
              <Layers className="h-3.5 w-3.5" aria-hidden />
              {projectSummary.os_packages.toLocaleString()} os packages
            </span>
          </div>
        </div>
        <div className="hidden md:block">
          <SeverityMini breakdown={projectSummary.breakdown} />
        </div>
        <div className="hidden gap-2 text-xs text-muted md:flex">
          <span>{counts.vulns} vulns</span>
          <span>{counts.sast} sast</span>
          <span>{counts.secrets} secrets</span>
        </div>
        <div className={`font-mono text-2xl font-semibold ${riskClass(projectSummary.risk_score)}`}>
          {projectSummary.risk_score}
        </div>
      </button>

      {expanded ? (
        <div className="border-t border-border px-4 pb-4">
          <div className="flex flex-wrap gap-2 py-3">
            {tabs.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => setTab(item.key)}
                className={`h-9 rounded border px-3 text-sm transition ${
                  tab === item.key
                    ? 'border-mirai-pink bg-mirai-pink/10 text-ink'
                    : 'border-border bg-panel2 text-muted hover:text-ink'
                }`}
              >
                {item.label} ({counts[item.key]})
              </button>
            ))}
          </div>

          {loading ? (
            <div className="flex items-center gap-2 py-8 text-sm text-muted">
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
              Loading project
            </div>
          ) : (
            <div className="divide-y divide-border overflow-hidden rounded border border-border">
              {visibleFindings.length ? (
                visibleFindings.map((finding) => <FindingCard key={finding.uid} finding={finding} />)
              ) : (
                <div className="bg-panel2 px-4 py-8 text-sm text-muted">No matching findings</div>
              )}
            </div>
          )}

          <div className="mt-3">
            <ToolChips tools={projectSummary.tools_ran} />
          </div>
        </div>
      ) : null}
    </article>
  )
}

