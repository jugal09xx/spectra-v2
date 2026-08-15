import { Search, X } from 'lucide-react'
import type { ReactNode } from 'react'
import type { Category, Layer, RuntimeContext, Severity, SourceFilter } from '../types'
import { useFilterStore } from '../stores/filterStore'
import { SEV_BG, SEV_COLORS, SEVERITY_ORDER } from '../utils/severity'

const selectClass =
  'h-10 rounded border border-border bg-panel2 px-3 text-sm text-ink transition hover:border-faint focus:border-mirai-pink'

function Select<T extends string>({
  value,
  onChange,
  children,
  label,
}: {
  value: T
  onChange: (value: T) => void
  children: ReactNode
  label: string
}) {
  return (
    <label className="min-w-0">
      <span className="sr-only">{label}</span>
      <select className={selectClass} value={value} onChange={(event) => onChange(event.target.value as T)}>
        {children}
      </select>
    </label>
  )
}

export function FilterBar() {
  const filters = useFilterStore()
  const activeCount = filters.activeCount()

  return (
    <section className="flex flex-col gap-3 rounded border border-border bg-panel p-3 shadow-panel">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex flex-wrap gap-2">
          {SEVERITY_ORDER.map((severity: Severity) => {
            const active = filters.severities.has(severity)
            return (
              <button
                type="button"
                key={severity}
                onClick={() => filters.toggleSeverity(severity)}
                className="h-9 rounded border px-3 text-xs font-semibold uppercase transition"
                style={{
                  color: active ? SEV_COLORS[severity] : '#8892a4',
                  borderColor: active ? SEV_COLORS[severity] : '#252c3d',
                  backgroundColor: active ? SEV_BG[severity] : '#1a1f2e',
                }}
              >
                {severity}
              </button>
            )
          })}
        </div>
        <div className="mx-1 hidden h-8 w-px bg-border lg:block" />
        <Select value={filters.status} onChange={filters.setStatus} label="Status">
          <option value="all">all status</option>
          <option value="untriaged">untriaged</option>
          <option value="tp">true pos</option>
          <option value="fp">false pos</option>
        </Select>
        <Select<Category | 'all'> value={filters.category} onChange={filters.setCategory} label="Type">
          <option value="all">all types</option>
          <option value="vulns">dependencies</option>
          <option value="sast">sast</option>
          <option value="secrets">secrets</option>
        </Select>
        <Select<Layer | 'all'> value={filters.layer} onChange={filters.setLayer} label="Layer">
          <option value="all">all layers</option>
          <option value="app">app dep</option>
          <option value="os">os</option>
          <option value="code">code</option>
        </Select>
        <Select<SourceFilter> value={filters.source} onChange={filters.setSource} label="Source">
          <option value="all">all sources</option>
          <option value="Grype">grype</option>
          <option value="Snyk">snyk sca</option>
          <option value="Semgrep">semgrep</option>
          <option value="Snyk Code">snyk code</option>
          <option value="Gitleaks">gitleaks</option>
        </Select>
        <Select<RuntimeContext> value={filters.runtimeContext} onChange={filters.setRuntimeContext} label="Context">
          <option value="all">all context</option>
          <option value="production">production</option>
          <option value="build">build</option>
          <option value="ci">ci</option>
          <option value="dev">dev</option>
          <option value="test">test</option>
        </Select>
      </div>
      <div className="flex flex-col gap-2 sm:flex-row">
        <label className="relative min-w-0 flex-1">
          <span className="sr-only">Search</span>
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
          <input
            className="h-10 w-full rounded border border-border bg-panel2 py-2 pl-9 pr-3 text-sm text-ink placeholder:text-faint"
            value={filters.query}
            onChange={(event) => filters.setQuery(event.target.value)}
            placeholder="Search id, file, package, CVE, CWE"
          />
        </label>
        {filters.isActive() ? (
          <button
            type="button"
            onClick={filters.clearAll}
            className="inline-flex h-10 items-center justify-center gap-2 rounded border border-border bg-surface px-3 text-sm text-ink transition hover:border-mirai-pink"
          >
            <X className="h-4 w-4" aria-hidden />
            clear ({activeCount})
          </button>
        ) : null}
      </div>
    </section>
  )
}
