import { useEffect } from 'react'
import { api } from './api/client'
import { EmptyState } from './components/EmptyState'
import { FilterBar } from './components/FilterBar'
import { Footer } from './components/Footer'
import { Header } from './components/Header'
import { ProjectBoard } from './components/ProjectBoard'
import { SummaryTiles } from './components/SummaryTiles'
import { TriageProgress } from './components/TriageProgress'
import { useData } from './hooks/useData'
import { useTriageStore } from './stores/triageStore'

export default function App() {
  const { summary, projects, findings, loading, error, refresh } = useData()
  const loadTriage = useTriageStore((state) => state.loadFromServer)

  useEffect(() => {
    void loadTriage()
  }, [loadTriage])

  const reload = async () => {
    await api.reload()
    await Promise.all([refresh(), loadTriage()])
  }

  return (
    <div className="min-h-screen">
      <Header loading={loading} onReload={reload} />
      <main className="mx-auto flex w-full max-w-7xl flex-col gap-5 px-4 pb-10 pt-4 sm:px-6 lg:px-8">
        {error ? (
          <div className="rounded border border-sev-critical/40 bg-sev-critical/10 px-4 py-3 text-sm text-ink">
            {error}
          </div>
        ) : null}
        <SummaryTiles summary={summary} loading={loading} />
        <TriageProgress findings={findings} />
        <FilterBar />
        {!loading && projects.length === 0 ? <EmptyState /> : <ProjectBoard projects={projects} />}
      </main>
      <Footer />
    </div>
  )
}

