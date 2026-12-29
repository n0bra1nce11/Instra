import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { api, query, type ApiError } from '../api/client'
import { toError, usePages, useResource } from '../api/hooks'
import type { Coverage, SnapshotItem, SnapshotReply } from '../api/types'
import { DataTable, type Column } from '../components/DataTable'
import { useSettled } from '../components/Evidence'
import {
  Availability,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Fields,
  LoadingState,
  More,
  Notice,
  Page,
  Search,
  Section,
  Select,
} from '../components/ui'
import { count, plural, sentence, when, words } from '../format'
import { ScopeView } from './Snapshots'

export function SnapshotDetail() {
  const { id = '' } = useParams()
  const r = useResource<SnapshotReply>(`snapshots/${encodeURIComponent(id)}`)
  const s = r.data?.snapshot
  return (
    <Page
      title={s?.name ?? id}
      intro={s && `Snapshot of ${when(s.created_at)}`}
      actions={s && <Remove id={s.id} name={s.name} />}
    >
      {r.loading && <LoadingState what="Loading the snapshot" />}
      {r.error && <ErrorState error={r.error} retry={r.reload} />}
      {r.data && s && (
        <>
          {r.data.incomplete_reasons.length > 0 && (
            <Notice title="This snapshot is incomplete">
              <ul className="list-disc pl-5">
                {r.data.incomplete_reasons.map((x) => (
                  <li key={x}>{sentence(x)}</li>
                ))}
              </ul>
            </Notice>
          )}
          <Section
            title="Coverage"
            hint="What could not be read is unknown. It is never treated as absent."
          >
            <div className="grid gap-3 md:grid-cols-2">
              {s.coverage.map((c) => (
                <CoverageCard key={c.component} c={c} />
              ))}
            </div>
          </Section>
          <Section title="Scope">
            <ScopeView
              reply={{
                scope: s.scope,
                targets: r.data.targets,
                target_counts: r.data.target_counts,
              }}
            />
            <div className="sheet p-4">
              <Fields
                rows={[
                  ['Snapshot', <code key="i">{s.id}</code>],
                  ['Finished', when(s.finished_at)],
                  ['System', `${s.host.os}, kernel ${s.host.kernel}`],
                ]}
              />
            </div>
          </Section>
          <Items id={s.id} coverage={s.coverage} />
        </>
      )}
    </Page>
  )
}

function CoverageCard({ c }: { c: Coverage }) {
  return (
    <div className="sheet space-y-2 p-4">
      <div className="flex flex-wrap justify-between gap-2">
        <h3>{sentence(c.component)}</h3>
        <Availability value={c.status} />
      </div>
      <p className="text-sm">
        {c.status === 'complete' || c.status === 'partial'
          ? `${plural(c.count, 'item')} recorded`
          : 'Nothing was read'}
        {c.issue_total > 0 && `, ${plural(c.issue_total, 'place')} not read`}
        {c.reason && ` (${words(c.reason)})`}
      </p>
      {c.limits_hit && c.limits_hit.length > 0 && (
        <p className="hint">Limits reached: {c.limits_hit.map(words).join(', ')}</p>
      )}
      {c.issues && c.issues.length > 0 && (
        <details className="text-sm">
          <summary>Places not read</summary>
          <ul
            className="mt-2 max-h-60 space-y-0.5 overflow-y-auto"
            tabIndex={0}
            aria-label={`Places not read in ${c.component}`}
          >
            {c.issues.map((i) => (
              <li key={i.path + i.reason}>
                <span className="mono">{i.path}</span>: {words(i.reason)}
              </li>
            ))}
            {c.issue_total > c.issues.length && (
              <li>and {count(c.issue_total - c.issues.length)} more</li>
            )}
          </ul>
        </details>
      )}
    </div>
  )
}

const columns: Column<SnapshotItem>[] = [
  {
    key: 'key',
    title: 'Item',
    className: 'min-w-64',
    sort: (i) => i.key,
    render: (i) => (
      <>
        <span className="mono">{i.key}</span>
        {i.redacted && <div className="hint">Name redacted</div>}
      </>
    ),
  },
  { key: 'state', title: 'State', render: (i) => sentence(i.state) },
  {
    key: 'attrs',
    title: 'Recorded values',
    className: 'min-w-72',
    render: (i) => (
      <span className="mono text-muted">
        {Object.entries(i.attrs ?? {})
          .map(([k, v]) => `${k}=${v}`)
          .join('  ')}
      </span>
    ),
  },
]

function Items({ id, coverage }: { id: string; coverage: Coverage[] }) {
  const available = coverage.filter((c) => c.status === 'complete' || c.status === 'partial')
  const [component, setComponent] = useState(available[0]?.component ?? 'filesystem')
  const [text, setText] = useState('')
  const q = useSettled(text)
  const list = usePages<
    { items: SnapshotItem[] | null; next: string; total: number },
    SnapshotItem
  >(`snapshots/${id}/items${query({ component, q, limit: 100 })}&after={next}`, (r) => ({
    rows: r.items,
    next: r.next,
    total: r.total,
  }))
  if (available.length === 0) return null
  return (
    <Section title="Recorded items">
      <div className="flex flex-wrap items-end gap-3">
        <Select
          label="Component"
          value={component}
          onChange={setComponent}
          options={available.map((c) => [c.component, sentence(c.component)])}
        />
        <Search label="Search items" value={text} onChange={setText} />
      </div>
      {list.error && <ErrorState error={list.error} retry={list.reload} />}
      {list.loading ? (
        <LoadingState what="Loading items" />
      ) : list.rows.length ? (
        <>
          <p className="hint" role="status">
            Showing {count(list.rows.length)} of {count(list.total ?? 0)} items
          </p>
          <DataTable
            caption="Recorded items"
            columns={columns}
            rows={list.rows}
            id={(i, n) => `${n} ${i.key}`}
            partial={list.more !== undefined}
          />
          <More more={list.more} />
        </>
      ) : (
        !list.error && (
          <EmptyState title={q ? 'No item matches.' : 'Nothing was recorded for this component.'} />
        )
      )}
    </Section>
  )
}

function Remove({ id, name }: { id: string; name: string }) {
  const go = useNavigate()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError>()
  const used = error?.code === 'referenced' ? (error.details as string[]) : undefined
  const remove = async () => {
    setBusy(true)
    try {
      await api(`snapshots/${id}`, {
        method: 'DELETE',
        body: { confirm: id, with_assessments: used ?? [] },
      })
      await go('/snapshots')
    } catch (e) {
      setError(toError(e))
      setBusy(false)
    }
  }
  return (
    <>
      <button type="button" className="btn btn-danger" onClick={() => setOpen(true)}>
        Delete
      </button>
      <ConfirmDialog
        open={open}
        title={`Delete snapshot ${name}?`}
        confirm={used ? 'Delete snapshot and comparisons' : 'Delete snapshot'}
        busy={busy}
        error={used ? undefined : error}
        onClose={() => {
          setOpen(false)
          setError(undefined)
        }}
        onConfirm={() => void remove()}
      >
        {used ? (
          <>
            <p role="alert">These comparisons use the snapshot and would be deleted with it:</p>
            <p className="mono">{used.join(', ')}</p>
          </>
        ) : (
          <p>
            The recorded state is removed from Instra. Your system is not changed. This cannot be
            undone.
          </p>
        )}
      </ConfirmDialog>
    </>
  )
}
