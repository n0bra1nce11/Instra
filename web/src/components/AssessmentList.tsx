import { useState } from 'react'
import { Link } from 'react-router'
import { query } from '../api/client'
import { usePages } from '../api/hooks'
import type { AssessmentSummary, Kind } from '../api/types'
import { count, sentence, when } from '../format'
import { DataTable, type Column } from './DataTable'
import { useSettled } from './Evidence'
import { EmptyState, ErrorState, Levels, LoadingState, More, Search, Select } from './ui'

export const assessmentColumns: Column<AssessmentSummary>[] = [
  {
    key: 'title',
    title: 'Assessment',
    className: 'min-w-56',
    sort: (a) => a.title,
    render: (a) => (
      <>
        <Link to={`/assessments/${a.id}`} className="break-words">
          {a.title}
        </Link>
        <div className="mono text-muted">{a.id}</div>
      </>
    ),
  },
  { key: 'kind', title: 'Type', render: (a) => sentence(a.kind), sort: (a) => a.kind },
  {
    key: 'date',
    title: 'Date',
    render: (a) => when(a.created_at),
    sort: (a) => a.created_at,
    className: 'whitespace-nowrap',
  },
  {
    key: 'findings',
    title: 'Findings',
    render: (a) => <Levels counts={a.findings} />,
    className: 'min-w-40',
  },
  {
    key: 'evidence',
    title: 'Evidence',
    render: (a) => count(a.evidence_total),
    sort: (a) => a.evidence_total,
    className: 'tabular-nums',
  },
  {
    key: 'complete',
    title: 'Complete',
    render: (a) => (a.incomplete ? 'No, parts unknown' : 'Yes'),
    sort: (a) => Number(a.incomplete),
  },
]

export function AssessmentList({ kind, children }: { kind?: Kind; children?: React.ReactNode }) {
  const [text, setText] = useState('')
  const [chosen, setChosen] = useState('')
  const q = useSettled(text)
  const list = usePages<
    { assessments: AssessmentSummary[] | null; next: number },
    AssessmentSummary
  >(`assessments${query({ kind: kind ?? chosen, q, limit: 50 })}&cursor={next}`, (r) => ({
    rows: r.assessments,
    next: r.next,
  }))
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-3">
        <Search label="Search title or checksum" value={text} onChange={setText} />
        {!kind && (
          <Select
            label="Type"
            value={chosen}
            onChange={setChosen}
            options={[
              ['', 'All types'],
              ['script', 'Script'],
              ['package', 'Package'],
              ['comparison', 'Comparison'],
            ]}
          />
        )}
      </div>
      {list.error && <ErrorState error={list.error} retry={list.reload} />}
      {list.loading ? (
        <LoadingState what="Loading assessments" />
      ) : list.rows.length > 0 ? (
        <>
          <DataTable
            caption="Assessments"
            columns={assessmentColumns}
            rows={list.rows}
            id={(a) => a.id}
            partial={list.more !== undefined}
          />
          <More more={list.more} />
        </>
      ) : (
        !list.error && (q || chosen ? <EmptyState title="No assessment matches." /> : children)
      )}
    </div>
  )
}
