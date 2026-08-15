import { useCallback, useEffect, useState } from 'react'
import { api } from '../api/client'
import type { FlatFinding, ProjectSummary, Summary } from '../types'

export function useData() {
  const [summary, setSummary] = useState<Summary | null>(null)
  const [projects, setProjects] = useState<ProjectSummary[]>([])
  const [findings, setFindings] = useState<FlatFinding[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const refresh = useCallback(async (refreshCache = false) => {
    setLoading(true)
    setError(null)
    try {
      const [nextSummary, nextProjects, nextFindings] = await Promise.all([
        api.getSummary(refreshCache),
        api.getProjects(refreshCache),
        api.getFindings(refreshCache),
      ])
      setSummary(nextSummary)
      setProjects(nextProjects)
      setFindings(nextFindings)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load SPECTRA data')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  return { summary, projects, findings, loading, error, refresh }
}

