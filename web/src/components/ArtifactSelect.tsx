import { useResource } from '../api/hooks'
import type { AssessmentSummary } from '../api/types'
import { ErrorState, Select } from './ui'

/** Chooses an inspected script or package. */
export function ArtifactSelect({
  label,
  value,
  onChange,
}: {
  label: string
  value: string
  onChange: (id: string) => void
}) {
  const r = useResource<{ assessments: AssessmentSummary[] | null; next: number }>(
    'assessments?kind=artifact&limit=200',
  )
  const options = (r.data?.assessments ?? []).map((a): [string, string] => [
    a.id,
    `${a.title} (${a.id})`,
  ])
  if (value && !options.some(([id]) => id === value)) options.unshift([value, value])
  return (
    <div className="space-y-2">
      <Select
        label={label}
        value={value}
        onChange={onChange}
        options={[['', 'No artifact'], ...options]}
      />
      {!!r.data?.next && <ListLimit what="artifacts" />}
      {r.error && <ErrorState error={r.error} retry={r.reload} />}
    </div>
  )
}

export function ListLimit({ what }: { what: string }) {
  return (
    <p className="hint">
      Only the newest 200 {what} are listed. Older ones work in the command line.
    </p>
  )
}
