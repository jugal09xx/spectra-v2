import { Check, ExternalLink, FileCode, Loader2, RotateCcw, X } from 'lucide-react'
import type { ReactNode } from 'react'
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import { useTriageStore } from '../stores/triageStore'
import type { Finding } from '../types'
import { SEV_BG, SEV_COLORS } from '../utils/severity'

function Chip({ children }: { children: ReactNode }) {
  return <span className="rounded border border-border bg-panel px-2 py-0.5 text-xs text-muted">{children}</span>
}

function OpenInEditorButton({ finding }: { finding: Finding }) {
  const [state, setState] = useState<'idle' | 'opening' | 'error'>('idle')
  const [error, setError] = useState('')
  // OS-layer findings without a file fall back to the project's Dockerfile on the server.
  const available = Boolean(finding.file) || finding.layer === 'os'
  const location = finding.file ? `${finding.file}${finding.line ? `:${finding.line}` : ''}` : ''

  const open = async () => {
    setState('opening')
    setError('')
    try {
      await api.openInEditor(finding.uid)
      setState('idle')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not open VS Code')
      setState('error')
    }
  }

  return (
    <>
      <button
        type="button"
        onClick={() => void open()}
        disabled={!available || state === 'opening'}
        title={available ? `Open ${location || 'Dockerfile'} in VS Code` : 'No source file recorded for this finding'}
        className="inline-flex h-6 shrink-0 items-center gap-1 rounded border border-border bg-panel px-2 text-xs text-ink transition hover:border-mirai-pink disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:border-border"
      >
        {state === 'opening' ? (
          <Loader2 className="h-3 w-3 animate-spin" aria-hidden />
        ) : (
          <FileCode className="h-3 w-3" aria-hidden />
        )}
        VS Code
      </button>
      {state === 'error' ? <div className="mt-1 w-full text-xs text-sev-critical">{error}</div> : null}
    </>
  )
}

export function FindingCard({ finding }: { finding: Finding }) {
  const [open, setOpen] = useState(false)
  const marks = useTriageStore((state) => state.marks)
  const patch = useTriageStore((state) => state.patch)
  const mark = marks[finding.uid] ?? finding.triage ?? { status: '', note: '' }
  const [note, setNote] = useState(mark.note)

  useEffect(() => {
    setNote(mark.note)
  }, [mark.note])

  const metadata = [
    finding.cve ? ['CVE', finding.cve] : null,
    finding.cwe ? ['CWE', finding.cwe] : null,
    finding.epss ? ['EPSS', finding.epss] : null,
    finding.dep_chain ? ['Chain', finding.dep_chain] : null,
    finding.fixed_in ? ['Fixed', finding.fixed_in] : null,
  ].filter(Boolean) as [string, string][]

  return (
    <div className="bg-panel2 px-4 py-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className="rounded border px-2 py-0.5 text-xs font-semibold uppercase"
              style={{
                color: SEV_COLORS[finding.severity],
                borderColor: SEV_COLORS[finding.severity],
                backgroundColor: SEV_BG[finding.severity],
              }}
            >
              {finding.severity}
            </span>
            <span className="font-mono text-sm font-semibold text-ink">{finding.id || 'unknown'}</span>
            <Chip>{finding.source}</Chip>
            <Chip>{finding.layer}</Chip>
            <Chip>{finding.ecosystem || 'unknown'}</Chip>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <span className="min-w-0 break-words font-mono text-xs text-muted">{finding.where || 'unknown location'}</span>
            <OpenInEditorButton finding={finding} />
          </div>
          {finding.detail ? (
            <div className="mt-3">
              <p className={`text-sm leading-6 text-ink ${open ? '' : 'max-h-12 overflow-hidden'}`}>{finding.detail}</p>
              {finding.detail.length > 150 ? (
                <button type="button" onClick={() => setOpen((value) => !value)} className="mt-1 text-xs text-mirai-pink">
                  {open ? 'less' : 'more'}
                </button>
              ) : null}
            </div>
          ) : null}
          {metadata.length || finding.url ? (
            <div className="mt-3 flex flex-wrap gap-2">
              {metadata.map(([label, value]) => (
                <span key={`${label}-${value}`} className="rounded border border-border bg-panel px-2 py-1 text-xs text-muted">
                  <span className="text-faint">{label}</span> {value}
                </span>
              ))}
              {finding.url ? (
                <a
                  href={finding.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 rounded border border-border bg-panel px-2 py-1 text-xs text-ink transition hover:border-mirai-pink"
                >
                  advisory <ExternalLink className="h-3 w-3" aria-hidden />
                </a>
              ) : null}
            </div>
          ) : null}
        </div>

        <div className="flex shrink-0 flex-row gap-2 lg:flex-col">
          <button
            type="button"
            title="Mark true positive"
            onClick={() => void patch(finding.uid, 'tp')}
            className={`inline-flex h-9 w-9 items-center justify-center rounded border transition ${
              mark.status === 'tp' ? 'border-ok bg-ok/15 text-ok' : 'border-border bg-panel text-muted hover:text-ok'
            }`}
          >
            <Check className="h-4 w-4" aria-hidden />
          </button>
          <button
            type="button"
            title="Mark false positive"
            onClick={() => void patch(finding.uid, 'fp')}
            className={`inline-flex h-9 w-9 items-center justify-center rounded border transition ${
              mark.status === 'fp'
                ? 'border-sev-critical bg-sev-critical/15 text-sev-critical'
                : 'border-border bg-panel text-muted hover:text-sev-critical'
            }`}
          >
            <X className="h-4 w-4" aria-hidden />
          </button>
          <button
            type="button"
            title="Clear triage"
            onClick={() => void patch(finding.uid, '', '')}
            className="inline-flex h-9 w-9 items-center justify-center rounded border border-border bg-panel text-muted transition hover:text-ink"
          >
            <RotateCcw className="h-4 w-4" aria-hidden />
          </button>
        </div>
      </div>

      {mark.status ? (
        <textarea
          className="mt-3 min-h-20 w-full resize-y rounded border border-border bg-panel px-3 py-2 text-sm text-ink placeholder:text-faint"
          value={note}
          onChange={(event) => setNote(event.target.value)}
          onBlur={() => void patch(finding.uid, undefined, note)}
          placeholder="Triage note"
        />
      ) : null}
    </div>
  )
}
