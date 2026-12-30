import type {
  Assessment,
  AssessmentReply,
  AssessmentSummary,
  Evidence,
  Finding,
  FindingRow,
  Overview,
  SnapshotReply,
  SnapshotSummary,
} from '../api/types'

export const finding: Finding = {
  id: 'fd-1',
  rule_id: 'INS-PRIV-001',
  rule_version: 1,
  title: 'Installer requests elevated privileges',
  category: 'privileged-operations',
  level: 'review',
  confidence: 'high',
  explanation: 'It asks for root.',
  recommendation: 'Read the commands.',
  false_positives: 'Routine.',
  evidence_ids: ['ev-1'],
  total: 1,
}
export const row: FindingRow = {
  ...finding,
  assessment: 'assessment-001',
  assessment_title: 'install.sh',
}
export const evidence: Evidence = {
  id: 'ev-1',
  class: 'PREDICTED',
  category: 'file.write',
  source: { module: 'analyzer', file: 'install.sh', line: 7 },
  subject: { kind: 'path', value: '/etc/<img src=x onerror=alert(1)>' },
  certainty: 'explicit',
  confidence: 'high',
  availability: 'available',
  excerpt: 'cp a /etc/x',
  explanation: 'Could create or modify this path.',
  related: ['ev-2'],
}
export const assessment: Assessment = {
  id: 'assessment-001',
  kind: 'script',
  title: 'install.sh',
  created_at: '2026-12-29T10:00:00Z',
  instra_version: '1.0.0',
  artifact: { name: 'install.sh', kind: 'script', sha256: 'abc', size: 10 },
  script: { dialect: 'bash', syntax: 'ok', lines: 9, statements: 8, truncated: false },
  summary: 'This shell script produced 1 evidence items.',
  incomplete: false,
  limitations: ['Static analysis can miss behaviour.'],
  findings: [
    finding,
    {
      ...finding,
      id: 'fd-2',
      title: 'Commands that are only known at run time',
      category: 'dynamic-behaviour',
    },
  ],
  evidence_total: 1,
}
export const reply: AssessmentReply = {
  assessment,
  evidence_counts: { class: { PREDICTED: 1 }, category: { 'file.write': 1 } },
  file_count: 0,
}
export const summary: AssessmentSummary = {
  id: 'assessment-001',
  kind: 'script',
  title: 'install.sh',
  created_at: '2026-12-29T10:00:00Z',
  incomplete: false,
  evidence_total: 1,
  findings: { review: 2 },
}
export const snaps: SnapshotSummary[] = [
  {
    id: 'snapshot-002',
    name: 'after',
    created_at: '2026-12-29T11:00:00Z',
    status: 'partial',
    items: 12,
  },
  {
    id: 'snapshot-001',
    name: 'before',
    created_at: '2026-12-29T10:00:00Z',
    status: 'complete',
    items: 11,
  },
]
export const overview: Overview = {
  database: {
    path: '/x',
    bytes: 1024,
    journal_bytes: 0,
    max_bytes: 1 << 30,
    schema: 1,
    assessments: 1,
    snapshots: 2,
  },
  totals: {
    kinds: { script: 1 },
    findings_by_level: { review: 2 },
    findings_by_category: { 'privileged-operations': 2 },
    assessments_by_day: [{ date: new Date().toISOString().slice(0, 10), count: 1 }],
  },
  recent: [summary],
  snapshots: snaps,
}
export const snapshot: SnapshotReply = {
  snapshot: {
    id: 'snapshot-002',
    name: 'after',
    created_at: '2026-12-29T11:00:00Z',
    finished_at: '2026-12-29T11:00:01Z',
    status: 'partial',
    roots: [],
    host: { os: 'Fixture Linux', kernel: '1' },
    scope: { components: ['filesystem', 'services'], roots: ['/etc'], limits: {} },
    coverage: [
      {
        component: 'filesystem',
        status: 'partial',
        count: 11,
        issue_total: 1,
        issues: [{ path: '/etc/private', reason: 'denied' }],
        truncated: false,
      },
      {
        component: 'services',
        status: 'unavailable',
        reason: 'missing',
        count: 0,
        issue_total: 0,
        truncated: false,
      },
    ],
  },
  targets: [],
  target_counts: {},
  incomplete_reasons: ['the services component is unavailable (missing)'],
}
