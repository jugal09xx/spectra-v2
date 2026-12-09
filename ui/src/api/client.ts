import type { FlatFinding, OpenResult, Project, ProjectSummary, Summary, TriageEntry } from '../types'

const API_BASE = import.meta.env.VITE_API_BASE ?? ''

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  if (!res.ok) {
    const text = await res.text()
    let message = text
    try {
      const detail = (JSON.parse(text) as { detail?: unknown }).detail
      if (typeof detail === 'string') message = detail
    } catch {
      // not JSON; keep the raw text
    }
    throw new Error(message || `${res.status} ${res.statusText}`)
  }
  return res.json() as Promise<T>
}

function qs(refresh?: boolean) {
  return refresh ? '?refresh=true' : ''
}

export const api = {
  getSummary: (refresh = false) => request<Summary>(`/api/summary${qs(refresh)}`),
  getProjects: (refresh = false) => request<ProjectSummary[]>(`/api/projects${qs(refresh)}`),
  getProject: (name: string, refresh = false) => request<Project>(`/api/projects/${encodeURIComponent(name)}${qs(refresh)}`),
  getFindings: (refresh = false) => request<FlatFinding[]>(`/api/findings${qs(refresh)}`),
  patchTriage: (uid: string, body: Partial<TriageEntry>) =>
    request<TriageEntry>(`/api/triage/${encodeURIComponent(uid)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  exportTriage: () => request<{ version: 2; marks: Record<string, TriageEntry> }>('/api/triage/export'),
  importTriage: (marks: Record<string, TriageEntry>) =>
    request<{ imported: number }>('/api/triage/import', {
      method: 'POST',
      body: JSON.stringify({ marks }),
    }),
  openInEditor: (uid: string) => request<OpenResult>(`/api/open/${encodeURIComponent(uid)}`, { method: 'POST' }),
  reload: () => request<{ project_count: number }>('/api/reload', { method: 'POST' }),
}

