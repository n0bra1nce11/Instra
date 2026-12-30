import { useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { api, query } from '../api/client'
import type { ApiError } from '../api/client'
import { toError, usePages, useResource } from '../api/hooks'
import type {
  Assessment,
  AssessmentReply,
  Counts,
  Coverage,
  PackageFile,
  PackageInfo,
  ScriptCoverage,
} from '../api/types'
import { DataTable, type Column } from '../components/DataTable'
import { EvidenceLedger, FindingCard, useSettled } from '../components/Evidence'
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
  Tallies,
} from '../components/ui'
import { bytes, count, plural, sentence, when } from '../format'

export function AssessmentDetail() {
  const { id = '' } = useParams()
  const r = useResource<AssessmentReply>(`assessments/${encodeURIComponent(id)}`)
  const a = r.data?.assessment
  return (
    <Page title={a?.title ?? id} intro={a && <p>{a.summary}</p>} actions={a && <Actions a={a} />}>
      {r.loading && <LoadingState what="Loading the assessment" />}
      {r.error && <ErrorState error={r.error} retry={r.reload} />}
      {r.data && a && <Content reply={r.data} a={a} />}
    </Page>
  )
}

function Actions({ a }: { a: Assessment }) {
  const go = useNavigate()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError>()
  const remove = async () => {
    setBusy(true)
    try {
      await api(`assessments/${a.id}`, { method: 'DELETE', body: { confirm: a.id } })
      await go('/assessments')
    } catch (e) {
      setError(toError(e))
      setBusy(false)
    }
  }
  return (
    <>
      {a.kind !== 'comparison' && (
        <Link to={`/snapshots?for=${a.id}`} className="btn">
          Snapshot for this
        </Link>
      )}
      <Link to={`/reports?id=${a.id}`} className="btn">
        Report
      </Link>
      <button type="button" className="btn btn-danger" onClick={() => setOpen(true)}>
        Delete
      </button>
      <ConfirmDialog
        open={open}
        title="Delete this assessment?"
        confirm="Delete assessment"
        busy={busy}
        error={error}
        onClose={() => setOpen(false)}
        onConfirm={() => void remove()}
      >
        <p>
          <span className="mono">{a.id}</span>, its findings and its evidence are removed from this
          computer. This cannot be undone. Snapshots stay.
        </p>
      </ConfirmDialog>
    </>
  )
}

function understood(c: ScriptCoverage | undefined) {
  if (!c || (!c.complete && !c.reasons?.length)) return 'Not recorded'
  return c.complete
    ? c.commands === 1
      ? 'Yes, the only command'
      : `Yes, all ${plural(c.commands, 'command')}`
    : 'Only in part'
}

function Content({ reply, a }: { reply: AssessmentReply; a: Assessment }) {
  const [, setParams] = useSearchParams()
  const findings = a.findings ?? []
  const unresolved = findings.filter((f) => f.category === 'dynamic-behaviour')
  const others = findings.filter((f) => f.category !== 'dynamic-behaviour')
  const link = (id: string) => (
    <button
      type="button"
      className="mono text-accent underline"
      onClick={() => setParams({ evidence: id })}
    >
      {id}
    </button>
  )
  return (
    <>
      {a.incomplete && (
        <Notice title="Some evidence is incomplete">
          <ul className="list-disc pl-5">
            {a.incomplete_reasons?.map((x) => (
              <li key={x}>{sentence(x)}</li>
            ))}
          </ul>
        </Notice>
      )}
      <Section title="Identity">
        <div className="sheet p-4">
          <Fields
            rows={[
              ['Assessment', <code key="i">{a.id}</code>],
              ['Type', sentence(a.kind)],
              ['Date', when(a.created_at)],
              ['File', a.artifact?.name],
              ['Size', a.artifact && bytes(a.artifact.size)],
              ['SHA-256', a.artifact && <code key="s">{a.artifact.sha256}</code>],
              ['Language', a.script?.dialect],
              [
                'Syntax',
                a.script &&
                  sentence(a.script.syntax) +
                    (a.script.syntax_error ? `: ${a.script.syntax_error}` : ''),
              ],
              ['Behaviour understood', a.script && understood(a.script.coverage)],
              ['Lines', a.script && count(a.script.lines)],
            ]}
          />
        </div>
      </Section>
      {a.comparison && <Compared c={a.comparison} />}
      <Section title="Findings" hint="Reasons to look closer, with the evidence behind each.">
        {others.length ? (
          others.map((f) => <FindingCard key={f.id} finding={f} link={link} />)
        ) : (
          <EmptyState title={unresolved.length ? 'No other rule matched.' : 'No rule matched.'}>
            {unresolved.length > 0 && 'See the findings below. '}
            That says nothing about behaviour Instra cannot see.
          </EmptyState>
        )}
      </Section>
      {unresolved.length > 0 && (
        <Section
          title="Only known at run time"
          hint="Static analysis could not determine these commands or targets."
        >
          {unresolved.map((f) => (
            <FindingCard key={f.id} finding={f} link={link} />
          ))}
        </Section>
      )}
      {a.package && <PackageView p={a.package} />}
      {reply.file_count > 0 && <Files id={a.id} />}
      <EvidenceLedger assessment={a.id} counts={reply.evidence_counts} />
      <Section title="Limitations">
        <ul className="list-disc space-y-1 pl-5 text-sm">
          {a.limitations?.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </Section>
    </>
  )
}

/** Zero items is a statement only for a component that was read. */
const recorded = (c: Coverage) => c.status === 'complete' || c.status === 'partial'

/** "insufficient" alone does not say what is missing. */
function outcomes(counts: Counts | undefined): Counts {
  const { insufficient, ...rest } = counts ?? {}
  return insufficient ? { ...rest, 'not enough evidence': insufficient } : rest
}

function Compared({ c }: { c: NonNullable<Assessment['comparison']> }) {
  return (
    <Section title="Comparison">
      <div className="grid gap-3 md:grid-cols-2">
        {(
          [
            ['Before', c.before],
            ['After', c.after],
          ] as const
        ).map(([label, s]) => (
          <div key={label} className="sheet space-y-2 p-4">
            <h3>
              {label}: <Link to={`/snapshots/${s.id}`}>{s.name}</Link>
            </h3>
            <p className="hint">{when(s.created_at)}</p>
            <ul className="space-y-1 text-sm">
              {s.coverage.map((v) => (
                <li key={v.component} className="flex flex-wrap justify-between gap-x-4">
                  <span>
                    {sentence(v.component)}
                    {recorded(v) && `: ${plural(v.count, 'item')}`}
                  </span>
                  <span className="flex gap-3">
                    {v.issue_total > 0 && (
                      <span className="text-muted">{plural(v.issue_total, 'place')} not read</span>
                    )}
                    <Availability value={v.status} />
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <h3>Observed differences</h3>
      <Tallies counts={c.changes} label="Observed differences" />
      {(c.unknown > 0 || c.content_not_compared > 0) && (
        <p className="hint">
          {c.unknown > 0 &&
            `In ${plural(c.unknown, 'further place')} the snapshots could not be compared. `}
          {c.content_not_compared > 0 &&
            `The content of ${plural(c.content_not_compared, 'file')} could not be compared.`}
        </p>
      )}
      {c.against && (
        <>
          <h3>
            Relation to <Link to={`/assessments/${c.against}`}>{c.against}</Link>
          </h3>
          <Tallies counts={outcomes(c.outcomes)} label="Relation to the artifact" />
          <p className="hint">
            Consistent means that a prediction and a difference agree. It does not prove the cause.
          </p>
        </>
      )}
    </Section>
  )
}

function PackageView({ p }: { p: PackageInfo }) {
  return (
    <Section
      title="Package"
      hint="The builder of the package states these values. They do not prove its origin."
    >
      <div className="sheet p-4">
        <Fields
          rows={[
            ['Name', p.name],
            ['Version', p.version],
            ['Architecture', p.architecture],
            ['Maintainer', p.maintainer],
            ['Section', p.section],
            ['Homepage', p.homepage && <span className="mono">{p.homepage}</span>],
            [
              'Description',
              <span key="d" className="whitespace-pre-line">
                {p.description}
              </span>,
            ],
            ['Unpacked size', bytes(p.unpacked_bytes)],
            [
              'Dependencies',
              p.dependencies?.length ? (
                <ul key="x">
                  {p.dependencies.map((d) => (
                    <li key={d.kind + d.value}>
                      {d.kind}: <span className="mono">{d.value}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                'None declared'
              ),
            ],
            [
              'Maintainer scripts',
              p.scripts?.length ? (
                <ul key="y">
                  {p.scripts.map((s) => (
                    <li key={s.name}>
                      <span className="mono">{s.name}</span>:{' '}
                      {s.syntax === 'ok' && !s.truncated
                        ? s.coverage?.reasons?.length
                          ? `parsed, but ${s.coverage.reasons.join('; ')}`
                          : 'analysed'
                        : `not fully analysed${s.syntax_error ? ` (${s.syntax_error})` : ''}`}
                      , {bytes(s.size)}
                    </li>
                  ))}
                </ul>
              ) : (
                'None'
              ),
            ],
            [
              'Configuration files',
              p.conffiles?.length ? (
                <span key="z" className="mono">
                  {p.conffiles.join(', ')}
                </span>
              ) : undefined,
            ],
          ]}
        />
      </div>
    </Section>
  )
}

const fileColumns: Column<PackageFile>[] = [
  {
    key: 'path',
    title: 'Path',
    className: 'min-w-64',
    sort: (f) => f.path,
    render: (f) => (
      <span className="mono">
        {f.path}
        {f.link_target && ` → ${f.link_target}`}
      </span>
    ),
  },
  {
    key: 'type',
    title: 'Type',
    sort: (f) => f.type,
    render: (f) => sentence(f.type) + (f.format ? ` (${f.format})` : ''),
  },
  {
    key: 'mode',
    title: 'Mode',
    sort: (f) => f.mode,
    render: (f) => <span className="mono">{f.mode}</span>,
  },
  { key: 'owner', title: 'Owner', render: (f) => `${f.owner}:${f.group}` },
  {
    key: 'size',
    title: 'Size',
    sort: (f) => f.size,
    render: (f) => bytes(f.size),
    className: 'whitespace-nowrap',
  },
  {
    key: 'notes',
    title: 'Notes',
    render: (f) =>
      [f.redacted && 'name redacted', f.conffile && 'configuration file', ...(f.issues ?? [])]
        .filter(Boolean)
        .join('; '),
  },
]

function Files({ id }: { id: string }) {
  const [text, setText] = useState('')
  const q = useSettled(text)
  const list = usePages<{ files: PackageFile[]; next: number; total: number }, PackageFile>(
    `assessments/${id}/files${query({ q, limit: 100 })}&cursor={next}`,
    (r) => ({
      rows: r.files,
      next: r.next,
      total: r.total,
    }),
  )
  return (
    <Section title="Files in the package">
      <Search label="Search paths" value={text} onChange={setText} />
      {list.error && <ErrorState error={list.error} retry={list.reload} />}
      {list.loading ? (
        <LoadingState what="Loading files" />
      ) : list.rows.length ? (
        <>
          <p className="hint" role="status">
            Showing {count(list.rows.length)} of {count(list.total ?? 0)} files
          </p>
          <DataTable
            caption="Files in the package"
            columns={fileColumns}
            rows={list.rows}
            id={(f, n) => `${n} ${f.path}`}
            partial={list.more !== undefined}
          />
          <More more={list.more} />
        </>
      ) : (
        !list.error && <EmptyState title="No file matches." />
      )}
    </Section>
  )
}
