import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { useJob, useResource } from '../api/hooks'
import type { AssessmentSummary, SnapshotSummary } from '../api/types'
import { AssessmentList } from '../components/AssessmentList'
import { EmptyState, ErrorState, LoadingState, Page, Section, Select } from '../components/ui'
import { Progress } from '../components/Upload'
import { when } from '../format'

export function Changes() {
  return (
    <Page
      title="Changes"
      intro="Compare two snapshots, and relate the differences to an installer you inspected. Snapshots show what differs between two moments, not what caused it."
    >
      <Compare />
      <Section title="Earlier comparisons">
        <AssessmentList kind="comparison">
          <EmptyState title="No comparison yet." />
        </AssessmentList>
      </Section>
    </Page>
  )
}

function Compare() {
  const snaps = useResource<{ snapshots: SnapshotSummary[] | null }>('snapshots?limit=200')
  const arts = useResource<{ assessments: AssessmentSummary[] | null }>('assessments?limit=200')
  const list = snaps.data?.snapshots ?? []
  const [picked, setPicked] = useState<{ before?: string; after?: string }>({})
  const [against, setAgainst] = useState('')
  const [other, setOther] = useState(false)
  const go = useNavigate()
  const work = useJob((j) => void go(`/assessments/${j.result?.['id']}`))
  if (snaps.loading) return <LoadingState what="Loading snapshots" />
  if (snaps.error) return <ErrorState error={snaps.error} retry={snaps.reload} />
  if (list.length < 2)
    return (
      <EmptyState title="A comparison needs two snapshots.">
        <Link to="/snapshots">Create one</Link> before and one after an installation.
      </EmptyState>
    )
  const before = picked.before ?? list[1]?.id ?? '' // the list starts with the newest
  const after = picked.after ?? list[0]?.id ?? ''
  const options = list.map((s): [string, string] => [s.id, `${s.name}, ${when(s.created_at)}`])
  const artifacts = (arts.data?.assessments ?? []).filter((a) => a.kind !== 'comparison')
  return (
    <Section title="Compare snapshots">
      <form
        className="sheet space-y-4 p-4"
        onSubmit={(e) => {
          e.preventDefault()
          work.start('comparisons', { before, after, against, allow_incompatible: other })
        }}
      >
        <div className="grid gap-4 md:grid-cols-3">
          <Select
            label="Before"
            value={before}
            onChange={(v) => setPicked({ ...picked, before: v })}
            options={options}
          />
          <Select
            label="After"
            value={after}
            onChange={(v) => setPicked({ ...picked, after: v })}
            options={options}
          />
          <Select
            label="Relate to an artifact"
            value={against}
            onChange={setAgainst}
            options={[
              ['', 'No artifact'],
              ...artifacts.map((a): [string, string] => [a.id, `${a.title} (${a.id})`]),
            ]}
          />
        </div>
        {work.error?.code === 'incompatible_snapshots' && (
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              className="size-4 accent-accent"
              checked={other}
              onChange={(e) => setOther(e.target.checked)}
            />
            Compare anyway, with low confidence
          </label>
        )}
        <button
          type="submit"
          className="btn btn-primary"
          disabled={work.running || before === after}
        >
          Compare
        </button>
        {before === after && <p className="hint">Choose two different snapshots.</p>}
      </form>
      <Progress control={work} what="Comparing" />
      {work.error && <ErrorState error={work.error} />}
    </Section>
  )
}
