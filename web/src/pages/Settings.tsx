import { CircleCheck, CircleX, TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import { api, type ApiError } from '../api/client'
import { toError, useResource } from '../api/hooks'
import type { Diagnosis, Settings as Data } from '../api/types'
import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Fields,
  LoadingState,
  Page,
  Section,
} from '../components/ui'
import { bytes, count, plural, sentence } from '../format'

export function Settings() {
  const r = useResource<Data>('settings')
  return (
    <Page
      title="Settings"
      intro="Settings live in one configuration file that only you can change. Edit it in a text editor, then restart instra ui."
    >
      {r.loading && <LoadingState what="Loading settings" />}
      {r.error && <ErrorState error={r.error} retry={r.reload} />}
      {r.data && (
        <>
          <Section title="Installation">
            <div className="sheet p-4">
              <Fields
                rows={[
                  ['Version', `${r.data.version.version} (${r.data.version.commit})`],
                  ['Built for', `${r.data.version.target}, ${r.data.version.go}`],
                  ['Address', <code key="a">{r.data.address}</code>],
                  [
                    'Configuration file',
                    r.data.config.path ? (
                      <code key="c">{r.data.config.path}</code>
                    ) : (
                      'None found. The defaults apply.'
                    ),
                  ],
                  [
                    'Default directories',
                    <span key="d" className="mono">
                      {r.data.default_scope.roots?.join(', ')}
                    </span>,
                  ],
                ]}
              />
            </div>
          </Section>
          <Section title="Active configuration">
            <div className="grid gap-3 md:grid-cols-2">
              {Object.entries(r.data.config)
                .filter(
                  (x): x is [string, Record<string, unknown>] =>
                    typeof x[1] === 'object' && x[1] !== null,
                )
                .map(([name, values]) => (
                  <div key={name} className="sheet space-y-2 p-4">
                    <h3 className="mono">[{name}]</h3>
                    <Fields
                      rows={Object.entries(values).map(([k, v]): [string, string] => [k, show(v)])}
                    />
                  </div>
                ))}
            </div>
          </Section>
          <Section title="Storage">
            <div className="sheet p-4">
              <Fields
                rows={[
                  ['Database', <code key="p">{r.data.database.path}</code>],
                  [
                    'Used',
                    `${bytes(r.data.database.bytes + r.data.database.journal_bytes)} of ${bytes(r.data.database.max_bytes)}`,
                  ],
                  [
                    'Stored',
                    `${plural(r.data.database.assessments, 'assessment')}, ${plural(r.data.database.snapshots, 'snapshot')}`,
                  ],
                ]}
              />
            </div>
            <Prune onDone={r.reload} />
          </Section>
        </>
      )}
      <Doctor />
    </Page>
  )
}

function show(v: unknown): string {
  if (Array.isArray(v)) return v.length ? v.join(', ') : 'none'
  if (v === null || v === '') return 'none'
  if (v === 0) return 'default (0)'
  return String(v)
}

function Prune({ onDone }: { onDone: () => void }) {
  const [keep, setKeep] = useState('50')
  const [days, setDays] = useState('90')
  const [found, setFound] = useState<string[]>()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError>()
  const [done, setDone] = useState<number>()
  const run = async (dry: boolean) => {
    setBusy(true)
    setError(undefined)
    try {
      const r = await api<{ deleted: string[] }>('assessments/prune', {
        method: 'POST',
        body: {
          keep_last: Number(keep),
          older_than_days: Number(days),
          dry_run: dry,
          confirm: !dry,
          ...(dry ? {} : { ids: found }),
        },
      })
      if (dry) {
        setDone(undefined)
        setFound(r.deleted)
        setOpen(r.deleted.length > 0)
      } else {
        setOpen(false)
        setFound(undefined)
        setDone(r.deleted.length)
        onDone()
      }
    } catch (e) {
      setError(toError(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <form
      className="sheet space-y-3 p-4"
      onSubmit={(e) => {
        e.preventDefault()
        void run(true)
      }}
    >
      <h3>Remove old assessments</h3>
      <p className="hint">
        Only assessments that are beyond the newest ones and older than the age are removed.
        Snapshots stay.
      </p>
      <div className="flex flex-wrap items-end gap-4">
        <div>
          <label className="label" htmlFor="prune-keep">
            Keep the newest
          </label>
          <input
            id="prune-keep"
            type="number"
            min={0}
            max={1000000}
            required
            className="field w-32"
            value={keep}
            onChange={(e) => setKeep(e.target.value)}
          />
        </div>
        <div>
          <label className="label" htmlFor="prune-days">
            Older than (days)
          </label>
          <input
            id="prune-days"
            type="number"
            min={0}
            max={36500}
            required
            className="field w-32"
            value={days}
            onChange={(e) => setDays(e.target.value)}
          />
        </div>
        <button type="submit" className="btn" disabled={busy}>
          Find old assessments
        </button>
      </div>
      {found?.length === 0 && <p role="status">Nothing is old enough to remove.</p>}
      {done !== undefined && <p role="status">Removed {plural(done, 'assessment')}.</p>}
      {error && !open && <ErrorState error={error} />}
      <ConfirmDialog
        open={open}
        title={`Delete ${plural(found?.length ?? 0, 'assessment')}?`}
        confirm="Delete them"
        busy={busy}
        error={error}
        onClose={() => setOpen(false)}
        onConfirm={() => void run(false)}
      >
        <p>This cannot be undone.</p>
        <p className="mono max-h-40 overflow-y-auto">{found?.slice(0, 200).join(', ')}</p>
        {(found?.length ?? 0) > 200 && (
          <p className="hint">and {count((found?.length ?? 0) - 200)} more</p>
        )}
      </ConfirmDialog>
    </form>
  )
}

const icons = {
  ok: [CircleCheck, 'text-observed'],
  warning: [TriangleAlert, 'text-review'],
  failed: [CircleX, 'text-issue'],
} as const

function Doctor() {
  const r = useResource<Diagnosis>('doctor')
  return (
    <Section
      title="Health check"
      actions={
        <button type="button" className="btn" onClick={r.reload} disabled={r.loading}>
          Check again
        </button>
      }
    >
      {r.loading && <LoadingState what="Checking" />}
      {r.error && <ErrorState error={r.error} retry={r.reload} />}
      {r.data &&
        (r.data.checks.length ? (
          <ul className="sheet divide-y divide-line">
            {r.data.checks.map((c) => {
              const [Icon, color] = icons[c.status]
              return (
                <li
                  key={c.name}
                  className="grid gap-x-4 gap-y-0.5 px-4 py-2.5 text-sm sm:grid-cols-[7rem_12rem_minmax(0,1fr)]"
                >
                  <span className={`inline-flex items-center gap-1.5 ${color}`}>
                    <Icon size={15} aria-hidden />
                    {c.status === 'ok' ? 'OK' : sentence(c.status)}
                  </span>
                  <span className="font-medium">{sentence(c.name)}</span>
                  <span className="break-words text-muted">{c.detail}</span>
                </li>
              )
            })}
          </ul>
        ) : (
          <EmptyState title="No checks ran." />
        ))}
    </Section>
  )
}
