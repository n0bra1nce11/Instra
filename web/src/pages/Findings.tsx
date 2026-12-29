import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { query } from '../api/client'
import { usePages } from '../api/hooks'
import type { FindingRow } from '../api/types'
import { FindingCard, useSettled } from '../components/Evidence'
import { EmptyState, ErrorState, LoadingState, More, Page, Search, Select } from '../components/ui'

export function Findings() {
  const [params, setParams] = useSearchParams()
  const level = params.get('level') ?? ''
  const [text, setText] = useState('')
  const q = useSettled(text)
  const list = usePages<{ findings: FindingRow[] | null; next: number }, FindingRow>(
    `findings${query({ level, q, limit: 50 })}&cursor={next}`,
    (r) => ({
      rows: r.findings,
      next: r.next,
    }),
  )
  return (
    <Page
      title="Findings"
      intro="What the rules matched, across all assessments. A finding is a reason to look closer. It does not show that software is harmful, and having none does not show that it can be trusted."
    >
      <div className="flex flex-wrap items-end gap-3">
        <Search label="Search title or rule" value={text} onChange={setText} />
        <Select
          label="Level"
          value={level}
          onChange={(v) => setParams(v ? { level: v } : {})}
          options={[
            ['', 'All levels'],
            ['issue', 'Issue: established weakness'],
            ['review', 'Review: worth checking'],
            ['info', 'Info: worth knowing'],
          ]}
        />
      </div>
      {list.error && <ErrorState error={list.error} retry={list.reload} />}
      {list.loading ? (
        <LoadingState what="Loading findings" />
      ) : list.rows.length > 0 ? (
        <>
          <ul className="space-y-2">
            {list.rows.map((f) => (
              <li key={`${f.assessment} ${f.id}`}>
                <p className="mb-1 text-sm text-muted">
                  In <Link to={`/assessments/${f.assessment}`}>{f.assessment_title}</Link>
                </p>
                <FindingCard
                  finding={f}
                  link={(id) => (
                    <Link className="mono" to={`/assessments/${f.assessment}?evidence=${id}`}>
                      {id}
                    </Link>
                  )}
                />
              </li>
            ))}
          </ul>
          <More more={list.more} loading={list.loading} />
        </>
      ) : (
        !list.error && (
          <EmptyState title={q || level ? 'No finding matches.' : 'No findings are recorded.'}>
            {!q && !level && 'That says nothing about behaviour Instra cannot see.'}
          </EmptyState>
        )
      )}
    </Page>
  )
}
