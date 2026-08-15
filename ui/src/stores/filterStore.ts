import { create } from 'zustand'
import type { Category, FilterState, Layer, RuntimeContext, Severity, SourceFilter } from '../types'

const ALL_SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const defaults = (): FilterState => ({
  severities: new Set(ALL_SEVERITIES),
  status: 'all',
  category: 'all',
  layer: 'all',
  source: 'all',
  runtimeContext: 'all',
  query: '',
})

interface FilterStore extends FilterState {
  toggleSeverity: (severity: Severity) => void
  setStatus: (status: FilterState['status']) => void
  setCategory: (category: FilterState['category']) => void
  setLayer: (layer: FilterState['layer']) => void
  setSource: (source: SourceFilter) => void
  setRuntimeContext: (context: RuntimeContext) => void
  setQuery: (query: string) => void
  clearAll: () => void
  isActive: () => boolean
  activeCount: () => number
}

export const useFilterStore = create<FilterStore>((set, get) => ({
  ...defaults(),
  toggleSeverity: (severity: Severity) =>
    set((state) => {
      const severities = new Set(state.severities)
      if (severities.has(severity)) {
        severities.delete(severity)
      } else {
        severities.add(severity)
      }
      return { severities }
    }),
  setStatus: (status) => set({ status }),
  setCategory: (category) => set({ category }),
  setLayer: (layer) => set({ layer }),
  setSource: (source) => set({ source }),
  setRuntimeContext: (runtimeContext) => set({ runtimeContext }),
  setQuery: (query) => set({ query }),
  clearAll: () => set(defaults()),
  isActive: () => get().activeCount() > 0,
  activeCount: () => {
    const state = get()
    let count = 0
    if (state.severities.size !== ALL_SEVERITIES.length) count += 1
    if (state.status !== 'all') count += 1
    if (state.category !== 'all') count += 1
    if (state.layer !== 'all') count += 1
    if (state.source !== 'all') count += 1
    if (state.runtimeContext !== 'all') count += 1
    if (state.query.trim()) count += 1
    return count
  },
}))

