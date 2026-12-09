export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Layer = 'app' | 'os' | 'code'
export type Category = 'vulns' | 'sast' | 'secrets'
export type TriageStatus = '' | 'tp' | 'fp'
export type SourceFilter = 'all' | 'Grype' | 'Snyk' | 'Semgrep' | 'Snyk Code' | 'Gitleaks'
export type RuntimeContext = 'all' | 'production' | 'build' | 'ci' | 'dev' | 'test'

export interface TriageEntry {
  status: TriageStatus
  note: string
}

export interface Finding {
  uid: string
  source: string
  category: Category
  id: string
  severity: Severity
  where: string
  detail: string
  ecosystem: string
  layer: Layer
  fixed_in: string
  cve: string
  url: string
  cwe: string
  dep_chain: string
  epss: string
  risk_score: number
  file: string
  line: number
  triage?: TriageEntry
}

export interface FlatFinding extends Finding {
  project: string
}

export interface Project {
  name: string
  source_path: string
  risk_score: number
  scan_method: 'image' | 'source'
  repo_type: string
  components: number
  os_packages: number
  ecosystem_counts: Record<string, number>
  tools_ran: {
    syft: boolean
    grype: boolean
    gitleaks: boolean
    semgrep: boolean
    snyk_sca: boolean
    snyk_code: boolean
  }
  breakdown: Record<Severity, number>
  counts: { vulns: number; sast: number; secrets: number }
  findings: { vulns: Finding[]; sast: Finding[]; secrets: Finding[] }
}

export type ProjectSummary = Omit<Project, 'findings'>

export interface Summary {
  generated: string
  reports_dir: string
  totals: Record<Severity, number>
  total_secrets: number
  total_components: number
  total_findings: number
  project_count: number
  n_image: number
  n_source: number
}

export interface OpenResult {
  opened: string
  line: number
  project_root: string
}

export interface FilterState {
  severities: Set<Severity>
  status: 'all' | 'untriaged' | 'tp' | 'fp'
  category: 'all' | Category
  layer: 'all' | Layer
  source: SourceFilter
  runtimeContext: RuntimeContext
  query: string
}

