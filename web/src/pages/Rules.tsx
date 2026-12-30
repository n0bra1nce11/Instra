import { useState } from 'react'
import { api, type ApiError } from '../api/client'
import { toError, useResource } from '../api/hooks'
import type { Rule, RuleCheck } from '../api/types'
import {
  EmptyState,
  ErrorState,
  Fields,
  LevelBadge,
  LoadingState,
  Page,
  Search,
  Section,
  Select,
} from '../components/ui'
import { plural, sentence } from '../format'

export function Rules() {
  const r = useResource<{ rules: Rule[] }>('rules')
  const [text, setText] = useState('')
  const [level, setLevel] = useState('')
  const q = text.toLowerCase()
  const shown = (r.data?.rules ?? []).filter(
    (x) =>
      (!level || x.level === level) &&
      `${x.id} ${x.title} ${x.category} ${x.explanation}`.toLowerCase().includes(q),
  )
  return (
    <Page
      title="Rules"
      intro="Findings come only from these rules. Each one matches recorded evidence and says what may make it harmless."
    >
      <div className="flex flex-wrap items-end gap-3">
        <Search label="Search rules" value={text} onChange={setText} />
        <Select
          label="Level"
          value={level}
          onChange={setLevel}
          options={[
            ['', 'All levels'],
            ['issue', 'Issue'],
            ['review', 'Review'],
            ['info', 'Info'],
          ]}
        />
      </div>
      {r.loading && <LoadingState what="Loading rules" />}
      {r.error && <ErrorState error={r.error} retry={r.reload} />}
      {r.data && (
        <>
          <p className="hint" role="status">
            {plural(shown.length, 'rule')}
          </p>
          {shown.length === 0 && <EmptyState title="No rule matches." />}
          <ul className="space-y-2">
            {shown.map((x) => (
              <li key={x.id}>
                <details className="sheet">
                  <summary className="flex flex-wrap items-center gap-x-4 gap-y-1 p-3">
                    <LevelBadge value={x.level} />
                    <span className="min-w-0 grow font-medium">{x.title}</span>
                    <span className="mono text-sm text-muted">{x.id}</span>
                  </summary>
                  <div className="space-y-3 border-t border-line p-4">
                    <p>{x.explanation}</p>
                    <Fields
                      rows={[
                        ['Next step', x.recommendation],
                        ['May be harmless', x.false_positives],
                        ['Category', sentence(x.category.replace(/-/g, ' '))],
                        ['Confidence', sentence(x.confidence)],
                        ['Version', String(x.version)],
                        [
                          'Defined in',
                          <span key="s" className="mono">
                            {x.source}
                          </span>,
                        ],
                      ]}
                    />
                    <p className="text-sm font-medium">Matches when</p>
                    <pre
                      className="mono max-h-72 overflow-auto rounded bg-sunk p-3"
                      tabIndex={0}
                      role="region"
                      aria-label={`Condition of ${x.id}`}
                    >
                      {JSON.stringify(x.match, null, 2)}
                    </pre>
                  </div>
                </details>
              </li>
            ))}
          </ul>
        </>
      )}
      <Check />
    </Page>
  )
}

function Check() {
  const [yaml, setYaml] = useState('')
  const [result, setResult] = useState<RuleCheck>()
  const [error, setError] = useState<ApiError>()
  const check = async () => {
    setError(undefined)
    setResult(undefined)
    try {
      setResult(await api<RuleCheck>('rules/validate', { method: 'POST', body: { yaml } }))
    } catch (e) {
      setError(toError(e))
    }
  }
  return (
    <Section
      title="Check your own rules"
      hint="Paste a rule file to see whether Instra accepts it. This does not store it. To use it, add its path to the configuration file."
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault()
          void check()
        }}
      >
        <label className="label" htmlFor="rule-yaml">
          Rule file (YAML)
        </label>
        <textarea
          id="rule-yaml"
          rows={8}
          className="field mono"
          spellCheck={false}
          value={yaml}
          onChange={(e) => setYaml(e.target.value)}
        />
        <button type="submit" className="btn" disabled={!yaml.trim()}>
          Check rules
        </button>
      </form>
      {error && <ErrorState error={error} />}
      {result && (
        <div role="status" className="sheet p-4">
          {result.valid ? (
            <p>Accepted: {plural(result.count, 'rule')}.</p>
          ) : (
            <>
              <p className="font-medium">Not accepted</p>
              <ul className="mt-1 list-disc pl-5 text-sm">
                {result.problems.map((p, i) => (
                  <li key={i}>
                    {p.line ? `Line ${p.line}: ` : ''}
                    {p.rule ? `${p.rule}: ` : ''}
                    {p.message}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </Section>
  )
}
