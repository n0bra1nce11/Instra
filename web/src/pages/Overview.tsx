import { Link } from 'react-router'
import { useResource } from '../api/hooks'
import type { Overview as Data } from '../api/types'
import { assessmentColumns } from '../components/AssessmentList'
import { DataTable } from '../components/DataTable'
import {
  Availability,
  EmptyState,
  ErrorState,
  Levels,
  LoadingState,
  Page,
  Section,
} from '../components/ui'
import { bytes, count, plural, sentence, when } from '../format'

export function Overview() {
  const r = useResource<Data>('overview')
  return (
    <Page
      title="Overview"
      intro="What Instra has recorded on this computer."
      actions={
        <>
          <Link to="/inspect" className="btn btn-primary">
            Inspect a file
          </Link>
          <Link to="/snapshots" className="btn">
            Create a snapshot
          </Link>
        </>
      }
    >
      {r.loading && <LoadingState what="Loading the overview" />}
      {r.error && <ErrorState error={r.error} retry={r.reload} />}
      {r.data && <Content data={r.data} />}
    </Page>
  )
}

function Content({ data }: { data: Data }) {
  const { database: db, totals, recent, snapshots } = data
  if (db.assessments === 0 && db.snapshots === 0)
    return (
      <EmptyState title="Nothing is recorded yet.">
        <ol className="list-decimal space-y-1 pl-5">
          <li>
            <Link to="/inspect">Inspect an installer</Link> to see what it declares and could do.
          </li>
          <li>
            <Link to="/snapshots">Create a snapshot</Link> for that installer.
          </li>
          <li>Run the installer yourself, if you decide to. Instra never does.</li>
          <li>
            Create a second snapshot and <Link to="/changes">compare the two</Link>.
          </li>
        </ol>
      </EmptyState>
    )
  return (
    <>
      <p className="sheet flex flex-wrap gap-x-6 gap-y-2 p-4">
        <span>{plural(db.assessments, 'assessment')}</span>
        <span>{plural(db.snapshots, 'snapshot')}</span>
        <Levels counts={totals.findings_by_level} />
        <span className="text-muted">
          {bytes(db.bytes + db.journal_bytes)} of {bytes(db.max_bytes)} used
        </span>
      </p>
      <Section title="Recent assessments" actions={<Link to="/assessments">All assessments</Link>}>
        {recent?.length ? (
          <DataTable
            caption="Recent assessments"
            columns={assessmentColumns}
            rows={recent}
            id={(a) => a.id}
          />
        ) : (
          <EmptyState title="No assessments yet." />
        )}
      </Section>
      <div className="grid gap-6 xl:grid-cols-2">
        <Section title="Findings by category">
          <Bars counts={totals.findings_by_category} />
        </Section>
        <Section title="Assessments in the last 30 days" hint="Days in UTC">
          <Days days={totals.assessments_by_day} />
        </Section>
      </div>
      <Section title="Latest snapshots" actions={<Link to="/snapshots">All snapshots</Link>}>
        {snapshots?.length ? (
          <ul className="sheet divide-y divide-line">
            {snapshots.map((s) => (
              <li key={s.id} className="flex flex-wrap justify-between gap-x-6 gap-y-1 px-4 py-2.5">
                <Link to={`/snapshots/${s.id}`}>{s.name}</Link>
                <span className="flex flex-wrap gap-x-5 text-sm text-muted">
                  {when(s.created_at)} · {plural(s.items, 'item')}
                  <Availability value={s.status} />
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState title="No snapshots yet." />
        )}
      </Section>
    </>
  )
}

function Bars({ counts }: { counts: Record<string, number> }) {
  const all = Object.entries(counts).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  if (all.length === 0) return <EmptyState title="No findings recorded." />
  const top = all.slice(0, 8)
  const max = top[0]?.[1] ?? 1
  return (
    <div className="sheet p-4">
      <ul aria-label="Findings by category" className="space-y-2.5">
        {top.map(([name, n]) => (
          <li key={name} className="text-sm">
            <div className="flex justify-between gap-4">
              <span>{sentence(name.replace(/-/g, ' '))}</span>
              <span className="tabular-nums">{count(n)}</span>
            </div>
            <svg
              className="mt-1 h-2 w-full text-accent"
              viewBox="0 0 100 2"
              preserveAspectRatio="none"
              aria-hidden
            >
              <rect width="100" height="2" fill="var(--sunk)" />
              <rect width={(100 * n) / max} height="2" fill="currentColor" />
            </svg>
          </li>
        ))}
      </ul>
      {all.length > top.length && (
        <p className="hint mt-3">
          {plural(all.length - top.length, 'more category', 'more categories')} not shown.
        </p>
      )}
    </div>
  )
}

function Days({ days }: { days: { date: string; count: number }[] }) {
  if (days.length === 0) return <EmptyState title="Nothing was assessed in the last 30 days." />
  const by = new Map(days.map((d) => [d.date, d.count]))
  const now = new Date()
  const all = Array.from({ length: 30 }, (_, i) => {
    const date = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - 29 + i),
    )
      .toISOString()
      .slice(0, 10)
    return { date, n: by.get(date) ?? 0 }
  })
  const max = Math.max(...all.map((d) => d.n), 1)
  return (
    <figure className="sheet p-4">
      <svg
        viewBox="0 0 300 90"
        className="w-full text-accent"
        role="img"
        aria-label={`Assessments per day: ${days.map((d) => `${d.date}: ${d.count}`).join(', ')}`}
      >
        <line x1="0" x2="300" y1="80.5" y2="80.5" stroke="var(--strong-line)" />
        {all.map((d, i) => (
          <rect
            key={d.date}
            x={i * 10 + 1}
            width="8"
            y={80 - (74 * d.n) / max}
            height={(74 * d.n) / max}
            fill="currentColor"
          >
            <title>{`${d.date}: ${d.n}`}</title>
          </rect>
        ))}
      </svg>
      <figcaption className="flex justify-between text-xs text-muted">
        <span>{all[0]?.date}</span>
        <span>most in one day: {count(max)}</span>
        <span>{all.at(-1)?.date}</span>
      </figcaption>
    </figure>
  )
}
