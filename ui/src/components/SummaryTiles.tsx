import { Boxes, FolderKanban, KeyRound, ShieldAlert } from 'lucide-react'
import type { Severity, Summary } from '../types'
import { SEV_COLORS } from '../utils/severity'

interface SummaryTilesProps {
  summary: Summary | null
  loading: boolean
}

const severityLabels: Severity[] = ['critical', 'high', 'medium', 'low']

export function SummaryTiles({ summary, loading }: SummaryTilesProps) {
  const tiles = [
    { label: 'Projects', value: summary?.project_count ?? 0, icon: FolderKanban, color: '#e8ecf4' },
    ...severityLabels.map((severity) => ({
      label: severity,
      value: summary?.totals?.[severity] ?? 0,
      icon: ShieldAlert,
      color: SEV_COLORS[severity],
    })),
    { label: 'Secrets', value: summary?.total_secrets ?? 0, icon: KeyRound, color: SEV_COLORS.high },
    { label: 'Components', value: summary?.total_components ?? 0, icon: Boxes, color: '#6ea8fe' },
  ]

  return (
    <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-7">
      {tiles.map((tile) => {
        const Icon = tile.icon
        return (
          <div key={tile.label} className="rounded border border-border bg-panel px-3 py-3 shadow-panel">
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs font-medium uppercase text-muted">{tile.label}</span>
              <Icon className="h-4 w-4" style={{ color: tile.color }} aria-hidden />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold text-ink">
              {loading && !summary ? '...' : tile.value.toLocaleString()}
            </div>
          </div>
        )
      })}
    </section>
  )
}
