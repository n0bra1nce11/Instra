import { X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useSearchParams } from 'react-router'
import { query } from '../api/client'
import { usePages, useResource } from '../api/hooks'
import type { Counts, Evidence, Finding } from '../api/types'
import { count, sentence, words } from '../format'
import { DataTable, type Column } from './DataTable'
import {
  classMeaning,
  EmptyState,
  ErrorState,
  EvidenceBadge,
  Fields,
  LevelBadge,
  LoadingState,
  More,
  Search,
  Section,
  Select,
} from './ui'

interface EvidencePage {
  evidence: Evidence[] | null
  next: number
  total: number
}

export function place(e: Evidence): string {
  const s = e.source
  if (s.file) return s.line ? `${s.file}:${s.line}` : s.file
  if (s.snapshots?.length) return s.snapshots.join(' → ')
  return s.artifact ?? s.module
}

/** Delays a changing text, so typing does not send a request per key. */
export function useSettled<T>(value: T, ms = 250): T {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setSettled(value), ms)
    return () => clearTimeout(t)
  }, [value, ms])
  return settled
}

const CLASSES = ['DECLARED', 'PREDICTED', 'OBSERVED', 'CORRELATED', 'UNKNOWN'] as const

/** The evidence ledger: every item, with the selected one shown beside it. */
export function EvidenceLedger({
  assessment,
  counts,
}: {
  assessment: string
  counts: { class: Counts; category: Counts }
}) {
  const [params, setParams] = useSearchParams()
  const [text, setText] = useState('')
  const [cls, setCls] = useState('')
  const [category, setCategory] = useState('')
  const q = useSettled(text)
  const list = usePages<EvidencePage, Evidence>(
    `assessments/${encodeURIComponent(assessment)}/evidence${query({ class: cls, category, q, limit: 100 })}&cursor={next}`,
    (r) => ({ rows: r.evidence, next: r.next, total: r.total }),
  )
  const chosen = params.get('evidence') ?? undefined
  const opener = useRef<Element>(null)
  const remember = useCallback((from: Element) => {
    opener.current = from
  }, [])
  const close = () => {
    if (opener.current instanceof HTMLElement && opener.current.isConnected) opener.current.focus()
    else document.querySelector('h1')?.focus()
    opener.current = null
    choose()
  }
  const choose = (id?: string) =>
    setParams(
      (p) => {
        if (id) p.set('evidence', id)
        else p.delete('evidence')
        return p
      },
      { preventScrollReset: true },
    )
  const columns = useMemo<Column<Evidence>[]>(
    () => [
      {
        key: 'class',
        title: 'Class',
        render: (e) => <EvidenceBadge value={e.class} />,
        sort: (e) => e.class,
      },
      {
        key: 'category',
        title: 'What',
        render: (e) => sentence(e.category),
        sort: (e) => e.category,
        className: 'whitespace-nowrap',
      },
      {
        key: 'subject',
        title: 'Subject',
        className: 'min-w-56',
        sort: (e) => e.subject.value,
        render: (e) => (
          <button
            type="button"
            className="mono text-left text-accent underline underline-offset-2"
            onClick={() => choose(e.id)}
          >
            {e.subject.value || '(empty)'}
          </button>
        ),
      },
      {
        key: 'certainty',
        title: 'Certainty',
        render: (e) => sentence(e.certainty),
        sort: (e) => e.certainty,
      },
      {
        key: 'source',
        title: 'Source',
        render: (e) => <span className="mono">{place(e)}</span>,
        sort: place,
        className: 'min-w-36',
      },
    ],
    // choose only wraps a stable setter
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  )
  return (
    <Section title="Evidence" hint="Select a subject to see its source and explanation.">
      <div className="flex flex-wrap items-end gap-3">
        <Search label="Search subject, source or explanation" value={text} onChange={setText} />
        <Select
          label="Class"
          value={cls}
          onChange={setCls}
          options={[
            ['', 'All classes'],
            ...CLASSES.filter((c) => counts.class[c]).map((c): [string, string] => [
              c,
              `${c} (${count(counts.class[c] ?? 0)})`,
            ]),
          ]}
        />
        <Select
          label="Category"
          value={category}
          onChange={setCategory}
          options={[
            ['', 'All categories'],
            ...Object.entries(counts.category)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([c, n]): [string, string] => [c, `${sentence(c)} (${count(n)})`]),
          ]}
        />
      </div>
      {chosen && (
        <EvidencePanel
          assessment={assessment}
          id={chosen}
          onChoose={choose}
          onClose={close}
          onOpen={remember}
        />
      )}
      {list.error && <ErrorState error={list.error} retry={list.reload} />}
      {list.loading ? (
        <LoadingState what="Loading evidence" />
      ) : list.rows.length === 0 ? (
        !list.error && <EmptyState title="No evidence matches these filters." />
      ) : (
        <>
          <p className="hint" role="status">
            Showing {count(list.rows.length)} of {count(list.total ?? list.rows.length)} items
          </p>
          <DataTable
            caption="Evidence"
            partial={list.more !== undefined}
            columns={columns}
            rows={list.rows}
            id={(e) => e.id}
            rowClass={(e) => `edge-${e.class}`}
            selected={chosen}
          />
          <More more={list.more} />
        </>
      )}
    </Section>
  )
}

function pairs(m: Record<string, string> | undefined) {
  if (!m || Object.keys(m).length === 0) return undefined
  return (
    <ul>
      {Object.entries(m).map(([k, v]) => (
        <li key={k}>
          {words(k)}: <span className="mono">{v}</span>
        </li>
      ))}
    </ul>
  )
}

function EvidencePanel({
  assessment,
  id,
  onChoose,
  onClose,
  onOpen,
}: {
  assessment: string
  id: string
  onChoose: (id: string) => void
  onClose: () => void
  onOpen: (from: Element) => void
}) {
  const r = useResource<EvidencePage>(
    `assessments/${encodeURIComponent(assessment)}/evidence${query({ ids: id })}`,
  )
  const box = useRef<HTMLElement>(null)
  const e = r.data?.evidence?.[0]
  const visit = useLocation().key // changes even when the same item is chosen again
  useEffect(() => {
    if (!e) return
    const from = document.activeElement
    if (from && from !== document.body && !box.current?.contains(from)) onOpen(from)
    box.current?.focus()
  }, [e, visit, onOpen])
  if (r.loading) return <LoadingState what="Loading this item" />
  if (r.error) return <ErrorState error={r.error} retry={r.reload} />
  if (!e) return <EmptyState title="This evidence is not stored with the assessment." />
  return (
    <aside
      ref={box}
      tabIndex={-1}
      aria-label="Selected evidence"
      className={`sheet edge-${e.class} space-y-4 p-4 outline-none`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <EvidenceBadge value={e.class} />
          <h3 className="mono mt-1 text-base">{e.subject.value || '(empty)'}</h3>
          <p className="hint">{classMeaning(e.class)}</p>
        </div>
        <button type="button" className="btn" onClick={onClose}>
          <X size={15} aria-hidden />
          Close
        </button>
      </div>
      <p>
        {e.explanation} {e.relevance}
      </p>
      <div className="grid gap-4 xl:grid-cols-2">
        <Fields
          rows={[
            ['Category', sentence(e.category)],
            ['Certainty', sentence(e.certainty)],
            ['Confidence', sentence(e.confidence)],
            ['Availability', e.availability === 'available' ? undefined : sentence(e.availability)],
            ['Before', pairs(e.before)],
            ['After', pairs(e.after)],
            ['Details', pairs(e.attributes)],
            ['Evidence ID', <code key="id">{e.id}</code>],
          ]}
        />
        <div className="min-w-0 space-y-2">
          <p className="text-sm">
            <span className="text-muted">Source</span> <span className="mono">{place(e)}</span>
          </p>
          {e.excerpt && (
            <pre className="mono overflow-x-auto rounded bg-sunk p-3 whitespace-pre-wrap">
              {e.excerpt}
            </pre>
          )}
          {e.limitations?.map((l) => (
            <p key={l} className="hint">
              {l}
            </p>
          ))}
          {e.related && e.related.length > 0 && (
            <div className="text-sm">
              <p className="text-muted">Related evidence</p>
              <ul className="flex flex-wrap gap-x-3">
                {e.related.slice(0, 20).map((x) => (
                  <li key={x}>
                    <button
                      type="button"
                      className="mono text-accent underline"
                      onClick={() => onChoose(x)}
                    >
                      {x}
                    </button>
                  </li>
                ))}
              </ul>
              {e.related.length > 20 && (
                <p className="hint">and {count(e.related.length - 20)} more</p>
              )}
            </div>
          )}
        </div>
      </div>
    </aside>
  )
}

export function FindingCard({
  finding: f,
  link,
}: {
  finding: Finding
  link: (evidence: string) => React.ReactNode
}) {
  return (
    <details className="sheet group">
      <summary className="flex flex-wrap items-center gap-x-4 gap-y-1 p-3">
        <LevelBadge value={f.level} />
        <span className="min-w-0 grow font-medium">{f.title}</span>
        <span className="text-sm text-muted">
          <span className="mono">{f.rule_id}</span> · {count(f.total)} matching
        </span>
      </summary>
      <div className="space-y-3 border-t border-line p-4">
        <p>{f.explanation}</p>
        <Fields
          rows={[
            ['Next step', f.recommendation],
            ['May be harmless', f.false_positives],
            ['Confidence', sentence(f.confidence)],
            ['Limitations', f.limitations?.join(' ')],
            [
              'Evidence',
              <ul key="e" className="flex flex-wrap gap-x-3">
                {f.evidence_ids.slice(0, 12).map((id) => (
                  <li key={id}>{link(id)}</li>
                ))}
                {f.total > Math.min(12, f.evidence_ids.length) && (
                  <li className="text-muted">
                    and {count(f.total - Math.min(12, f.evidence_ids.length))} more
                  </li>
                )}
              </ul>,
            ],
          ]}
        />
      </div>
    </details>
  )
}
