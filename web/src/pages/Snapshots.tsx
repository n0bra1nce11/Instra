import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { useJob, usePages, useResource } from '../api/hooks'
import { api, type ApiError } from '../api/client'
import { toError } from '../api/hooks'
import type { ScopeReply, Settings, SnapshotSummary } from '../api/types'
import { ArtifactSelect } from '../components/ArtifactSelect'
import { DataTable, type Column } from '../components/DataTable'
import { Progress } from '../components/Upload'
import {
  Availability,
  EmptyState,
  ErrorState,
  Fields,
  LoadingState,
  More,
  Notice,
  Page,
  Section,
} from '../components/ui'
import { count, plural, sentence, when } from '../format'

const columns: Column<SnapshotSummary>[] = [
  {
    key: 'name',
    title: 'Name',
    className: 'min-w-40',
    sort: (s) => s.name,
    render: (s) => (
      <>
        <Link to={`/snapshots/${s.id}`}>{s.name}</Link>
        <div className="mono text-muted">{s.id}</div>
      </>
    ),
  },
  {
    key: 'date',
    title: 'Date',
    sort: (s) => s.created_at,
    render: (s) => when(s.created_at),
    className: 'whitespace-nowrap',
  },
  {
    key: 'items',
    title: 'Items',
    sort: (s) => s.items,
    render: (s) => count(s.items),
    className: 'tabular-nums',
  },
  {
    key: 'status',
    title: 'Coverage',
    sort: (s) => s.status,
    render: (s) => <Availability value={s.status} />,
  },
]

export function Snapshots() {
  const list = usePages<{ snapshots: SnapshotSummary[] | null; next: number }, SnapshotSummary>(
    'snapshots?limit=50&cursor={next}',
    (r) => ({ rows: r.snapshots, next: r.next }),
  )
  return (
    <Page
      title="Snapshots"
      intro="A snapshot records selected files, packages, services and sockets at one moment. It only reads. It never changes the system."
    >
      <Create />
      <Section
        title="Stored snapshots"
        actions={list.rows.length > 1 && <Link to="/changes">Compare two snapshots</Link>}
      >
        {list.error && <ErrorState error={list.error} retry={list.reload} />}
        {list.loading ? (
          <LoadingState what="Loading snapshots" />
        ) : list.rows.length ? (
          <>
            <DataTable
              caption="Stored snapshots"
              columns={columns}
              rows={list.rows}
              id={(s) => s.id}
            />
            <More more={list.more} />
          </>
        ) : (
          !list.error && <EmptyState title="No snapshots yet." />
        )}
      </Section>
    </Page>
  )
}

const COMPONENTS = ['filesystem', 'packages', 'services', 'sockets', 'config']
const lines = (s: string) =>
  s
    .split('\n')
    .map((x) => x.trim())
    .filter(Boolean)

function Create() {
  const [params] = useSearchParams()
  const [name, setName] = useState('')
  const settings = useResource<Settings>('settings')
  const [hashPicked, setHash] = useState<boolean>()
  const [picked, setComponents] = useState<string[]>()
  const hash = hashPicked ?? settings.data?.default_scope.hash_targets ?? false
  const components = picked ?? settings.data?.default_scope.components ?? []
  const [target, setTarget] = useState(params.get('for') ?? '')
  const [approve, setApprove] = useState('')
  const [roots, setRoots] = useState('')
  const [preview, setPreview] = useState<{ body: string; reply: ScopeReply }>()
  const [error, setError] = useState<ApiError>()
  const [checking, setChecking] = useState(false)
  const go = useNavigate()
  const work = useJob('snapshot', (j) => void go(`/snapshots/${j.result?.['id']}`))
  const scope = {
    components,
    roots: lines(roots),
    for: target,
    approve: lines(approve),
    hash_targets: hash,
  }
  const body = JSON.stringify(scope)
  const shown = preview?.body === body ? preview.reply : undefined
  const check = async () => {
    setChecking(true)
    setError(undefined)
    try {
      setPreview({
        body,
        reply: await api<ScopeReply>('snapshots/scope', { method: 'POST', body: scope }),
      })
    } catch (e) {
      setError(toError(e))
    } finally {
      setChecking(false)
    }
  }
  return (
    <Section title="Create a snapshot">
      <form
        className="sheet space-y-4 p-4"
        onSubmit={(e) => {
          e.preventDefault()
          work.start('snapshots', { name, ...scope })
        }}
      >
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label className="label" htmlFor="snapshot-name">
              Name
            </label>
            <input
              id="snapshot-name"
              className="field"
              required
              maxLength={64}
              pattern="[A-Za-z0-9][A-Za-z0-9._\-]*"
              title="Letters, digits, dots, dashes and underscores"
              placeholder="before-install"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <ArtifactSelect
            label="Include paths from an inspected artifact"
            value={target}
            onChange={setTarget}
          />
        </div>
        <fieldset>
          <legend className="label">What to record</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
            {COMPONENTS.map((c) => (
              <label key={c} className="inline-flex min-h-6 items-center gap-2">
                <input
                  type="checkbox"
                  className="size-4 accent-accent"
                  checked={components.includes(c)}
                  onChange={(e) =>
                    setComponents(
                      COMPONENTS.filter((x) =>
                        x === c ? e.target.checked : components.includes(x),
                      ),
                    )
                  }
                />
                {c === 'config' ? 'Startup and package source files' : sentence(c)}
              </label>
            ))}
          </div>
        </fieldset>
        <details>
          <summary className="text-sm font-medium">More options</summary>
          <div className="mt-3 grid gap-4 md:grid-cols-2">
            <div>
              <label className="label" htmlFor="snapshot-roots">
                Directories to read instead of the usual ones
              </label>
              <textarea
                id="snapshot-roots"
                rows={3}
                className="field mono"
                placeholder="One absolute path per line"
                value={roots}
                onChange={(e) => setRoots(e.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor="snapshot-approve">
                Artifact locations you allow Instra to look at
              </label>
              <textarea
                id="snapshot-approve"
                rows={3}
                className="field mono"
                placeholder="One absolute path per line"
                value={approve}
                onChange={(e) => setApprove(e.target.value)}
              />
            </div>
            <label className="inline-flex items-center gap-2 text-sm md:col-span-2">
              <input
                type="checkbox"
                className="size-4 accent-accent"
                checked={hash}
                onChange={(e) => setHash(e.target.checked)}
              />
              Read artifact files to record a checksum, so that their content can be compared
            </label>
          </div>
        </details>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="btn"
            disabled={checking || components.length === 0}
            onClick={() => void check()}
          >
            Preview scope
          </button>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={work.running || components.length === 0}
          >
            Create snapshot
          </button>
        </div>
      </form>
      {settings.error && <ErrorState error={settings.error} retry={settings.reload} />}
      {error && <ErrorState error={error} />}
      {shown && <ScopeView reply={shown} />}
      <Progress control={work} what={`Creating snapshot ${work.job?.label ?? name}`} />
      {work.error && <ErrorState error={work.error} />}
    </Section>
  )
}

export function ScopeView({ reply }: { reply: ScopeReply }) {
  const { scope, targets, target_counts: n } = reply
  const refused = targets.filter((t) => t.status === 'not_authorized')
  return (
    <div className="space-y-3">
      <div className="sheet p-4">
        <Fields
          rows={[
            ['Records', scope.components.map(sentence).join(', ')],
            [
              'Directories',
              <span key="r" className="mono">
                {scope.roots?.join(', ') || 'none'}
              </span>,
            ],
            [
              'Left out',
              scope.exclude?.length ? (
                <span key="x" className="mono">
                  {scope.exclude.join(', ')}
                </span>
              ) : undefined,
            ],
            [
              'Checksums of artifact files',
              scope.targets_for &&
                (scope.hash_targets
                  ? 'Read and recorded'
                  : 'Not read, unless the file is in a listed directory'),
            ],
            [
              'Artifact paths',
              scope.targets_for &&
                `${plural(n['accepted'] ?? 0, 'path')} included, ${count(n['not_authorized'] ?? 0)} not authorised, ${count((n['protected'] ?? 0) + (n['rejected'] ?? 0))} never read`,
            ],
          ]}
        />
      </div>
      {!!scope.targets_omitted && (
        <Notice title={`${plural(scope.targets_omitted, 'artifact path')} left out`}>
          The artifact names more paths than one snapshot can include. What happens to these stays
          unknown.
        </Notice>
      )}
      {refused.length > 0 && (
        <Notice title={`${plural(n['not_authorized'] ?? 0, 'artifact path')} will not be read`}>
          <p>
            These are outside the usual software locations. To include them, name them or a parent
            directory under More options.
          </p>
          <ul
            className="mono mt-2 max-h-48 overflow-y-auto"
            tabIndex={0}
            aria-label="Paths that are not authorised"
          >
            {refused.map((t) => (
              <li key={t.path}>{t.path}</li>
            ))}
            {(n['not_authorized'] ?? 0) > refused.length && (
              <li>and {count((n['not_authorized'] ?? 0) - refused.length)} more</li>
            )}
          </ul>
        </Notice>
      )}
    </div>
  )
}
