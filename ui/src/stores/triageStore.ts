import { create } from 'zustand'
import { api } from '../api/client'
import type { TriageEntry, TriageStatus } from '../types'

interface TriageStore {
  marks: Record<string, TriageEntry>
  patch: (uid: string, status?: TriageStatus, note?: string) => Promise<void>
  loadFromServer: () => Promise<void>
  exportAll: () => Promise<Record<string, TriageEntry>>
  importAll: (marks: Record<string, TriageEntry>) => Promise<number>
}

const emptyEntry: TriageEntry = { status: '', note: '' }

export const useTriageStore = create<TriageStore>((set, get) => ({
  marks: {},
  patch: async (uid, status, note) => {
    const previous = get().marks
    const current = previous[uid] ?? emptyEntry
    const next = {
      status: status ?? current.status,
      note: note ?? current.note,
    }
    set({ marks: { ...previous, [uid]: next } })
    try {
      const saved = await api.patchTriage(uid, { status, note })
      set({ marks: { ...get().marks, [uid]: saved } })
    } catch (error) {
      set({ marks: previous })
      throw error
    }
  },
  loadFromServer: async () => {
    const data = await api.exportTriage()
    set({ marks: data.marks })
  },
  exportAll: async () => {
    const data = await api.exportTriage()
    set({ marks: data.marks })
    return data.marks
  },
  importAll: async (marks) => {
    const result = await api.importTriage(marks)
    set({ marks })
    return result.imported
  },
}))

