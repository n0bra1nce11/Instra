// Types of the versioned API. See docs/API.md.
export type EvidenceClass = 'DECLARED' | 'PREDICTED' | 'OBSERVED' | 'CORRELATED' | 'UNKNOWN'
export type Level = 'info' | 'review' | 'issue'
export type Kind = 'script' | 'package' | 'comparison'
export type Status = 'complete' | 'partial' | 'unavailable' | 'skipped'
export type Texts = Record<string, string>
export type Counts = Record<string, number>

export interface Evidence {
  id: string
  class: EvidenceClass
  category: string
  source: {
    module: string
    artifact?: string
    file?: string
    line?: number
    end_line?: number
    snapshots?: string[]
  }
  subject: { kind: string; value: string }
  before?: Texts
  after?: Texts
  certainty: string
  confidence: string
  availability: string
  excerpt?: string
  explanation: string
  relevance?: string
  limitations?: string[]
  related?: string[]
  attributes?: Texts
}

export interface Finding {
  id: string
  rule_id: string
  rule_version: number
  title: string
  category: string
  level: Level
  confidence: string
  explanation: string
  recommendation: string
  false_positives: string
  limitations?: string[]
  evidence_ids: string[]
  total: number
}
export interface FindingRow extends Finding {
  assessment: string
  assessment_title: string
}

export interface Coverage {
  component: string
  status: Status
  reason?: string
  count: number
  issues?: { path: string; reason: string }[]
  issue_total: number
  truncated: boolean
  limits_hit?: string[]
  missing?: string[]
}
export interface SnapshotInfo {
  id: string
  name: string
  created_at: string
  status: Status
  roots: { path: string; present: boolean }[] | null
  exclude?: string[]
  targets?: Counts
  coverage: Coverage[]
}

export interface PackageFile {
  path: string
  type: string
  mode: string
  size: number
  owner: string
  group: string
  link_target?: string
  sha256?: string
  format?: string
  executable?: boolean
  conffile?: boolean
  redacted?: boolean
  issues?: string[]
}
export interface PackageInfo {
  name: string
  version: string
  architecture: string
  maintainer: string
  description: string
  section?: string
  homepage?: string
  dependencies: { kind: string; value: string }[] | null
  conffiles: string[] | null
  scripts:
    | {
        name: string
        size: number
        dialect: string
        syntax: string
        syntax_error?: string
        truncated?: boolean
        coverage?: ScriptCoverage
      }[]
    | null
  unpacked_bytes: number
}
/** How much of a script's behaviour was understood. Older assessments lack it. */
export interface ScriptCoverage {
  commands: number
  complete: boolean
  reasons?: string[]
}
export interface ScriptInfo {
  dialect: string
  syntax: string
  syntax_error?: string
  lines: number
  statements: number
  truncated: boolean
  coverage?: ScriptCoverage
}

export interface Assessment {
  id: string
  kind: Kind
  title: string
  created_at: string
  instra_version: string
  artifact?: { name: string; kind: Kind; sha256: string; size: number }
  script?: ScriptInfo
  package?: PackageInfo
  comparison?: {
    before: SnapshotInfo
    after: SnapshotInfo
    against?: string
    changes: Counts
    unknown: number
    outcomes?: Counts
    content_not_compared: number
    incompatible_contexts?: boolean
  }
  summary: string
  incomplete: boolean
  incomplete_reasons?: string[]
  limitations: string[] | null
  findings: Finding[] | null
  evidence_total: number
}
export interface AssessmentReply {
  assessment: Assessment
  evidence_counts: { class: Counts; category: Counts }
  file_count: number
}
export interface AssessmentSummary {
  id: string
  kind: Kind
  title: string
  created_at: string
  artifact?: string
  sha256?: string
  incomplete: boolean
  evidence_total: number
  findings: Counts | null
}
export interface SnapshotSummary {
  id: string
  name: string
  created_at: string
  status: Status
  items: number
}

export interface Database {
  path: string
  bytes: number
  journal_bytes: number
  max_bytes: number
  schema: number
  assessments: number
  snapshots: number
}
export interface Overview {
  database: Database
  totals: {
    kinds: Counts
    findings_by_level: Counts
    findings_by_category: Counts
    assessments_by_day: { date: string; count: number }[]
  }
  recent: AssessmentSummary[] | null
  snapshots: SnapshotSummary[] | null
}

export interface Target {
  path: string
  status: 'accepted' | 'not_authorized' | 'protected' | 'rejected'
  reason?: string
}
export interface Scope {
  components: string[]
  roots: string[] | null
  exclude?: string[]
  targets_for?: string
  targets_omitted?: number
  hash_targets?: boolean
  limits: Counts
}
export interface ScopeReply {
  scope: Scope
  targets: Target[]
  target_counts: Counts
}
export interface SnapshotReply {
  snapshot: SnapshotInfo & {
    scope: Scope
    finished_at: string
    host: { os: string; kernel: string }
  }
  targets: Target[]
  target_counts: Counts
  incomplete_reasons: string[]
}
export interface SnapshotItem {
  key: string
  redacted?: boolean
  state: string
  attrs?: Texts
}

export interface Rule {
  id: string
  version: number
  title: string
  category: string
  level: Level
  confidence: string
  explanation: string
  recommendation: string
  false_positives: string
  match: unknown
  source: string
}
export interface RuleCheck {
  valid: boolean
  count: number
  problems: { line?: number; rule?: string; message: string }[]
}
export interface Settings {
  version: { version: string; commit: string; go: string; target: string }
  config: { path?: string } & Record<string, unknown>
  database: Database
  address: string
  default_scope: Scope
}
export interface Diagnosis {
  ok: boolean
  checks: { name: string; status: 'ok' | 'warning' | 'failed'; detail: string }[]
}
export interface Job {
  id: string
  kind: string
  label: string
  state: 'running' | 'succeeded' | 'failed' | 'cancelled'
  stage?: string
  done: number
  started_at: string
  result?: Record<string, string>
  error?: { code: string; message: string }
}
