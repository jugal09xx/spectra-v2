import { CheckCircle2, CircleDot, XCircle } from 'lucide-react'
import type { FlatFinding, TriageEntry } from '../types'
import { useTriageStore } from '../stores/triageStore'

interface TriageProgressProps {
  findings: FlatFinding[]
}

function statusOf(uid: string, triage: TriageEntry | undefined, marks: Record<string, TriageEntry>) {
  return marks[uid]?.status ?? triage?.status ?? ''
}

export function TriageProgress({ findings }: TriageProgressProps) {
  const marks = useTriageStore((state) => state.marks)
  const total = findings.length
  const tp = findings.filter((f) => statusOf(f.uid, f.triage, marks) === 'tp').length
  const fp = findings.filter((f) => statusOf(f.uid, f.triage, marks) === 'fp').length
  const untriaged = Math.max(total - tp - fp, 0)
  const rows = [
    { label: 'True pos', value: tp, color: '#46c08d', icon: CheckCircle2 },
    { label: 'False pos', value: fp, color: '#ff4d6a', icon: XCircle },
    { label: 'Untriaged', value: untriaged, color: '#8892a4', icon: CircleDot },
  ]

  return (
    <section className="grid gap-3 lg:grid-cols-3">
      {rows.map((row) => {
        const Icon = row.icon
        const pct = total ? Math.round((row.value / total) * 100) : 0
        return (
          <div key={row.label} className="rounded border border-border bg-panel px-4 py-3">
            <div className="flex items-center justify-between gap-3 text-sm">
              <div className="flex items-center gap-2 text-ink">
                <Icon className="h-4 w-4" style={{ color: row.color }} aria-hidden />
                <span>{row.label}</span>
              </div>
              <span className="font-mono text-muted">{row.value.toLocaleString()}</span>
            </div>
            <div className="mt-3 h-2 overflow-hidden rounded bg-panel2">
              <div className="h-full rounded" style={{ width: `${pct}%`, backgroundColor: row.color }} />
            </div>
          </div>
        )
      })}
    </section>
  )
}

