import { Download } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router'
import { apiFile, query, type ApiError } from '../api/client'
import { toError, useResource } from '../api/hooks'
import type { AssessmentSummary } from '../api/types'
import {
  EmptyState,
  ErrorState,
  LoadingState,
  Notice,
  Page,
  Section,
  Select,
} from '../components/ui'
import { when } from '../format'

const EXT: Record<string, string> = { html: 'html', markdown: 'md', json: 'json' }

export function Reports() {
  const [params, setParams] = useSearchParams()
  const id = params.get('id') ?? ''
  const [format, setFormat] = useState('html')
  const [host, setHost] = useState(false)
  const list = useResource<{ assessments: AssessmentSummary[] | null }>('assessments?limit=200')
  const rows = [...(list.data?.assessments ?? [])]
  if (id && !rows.some((a) => a.id === id))
    rows.unshift({ id, title: id, created_at: '' } as AssessmentSummary)
  return (
    <Page
      title="Reports"
      intro="Export an assessment as HTML, Markdown or JSON. Every report states its scope and limitations."
    >
      {list.loading && <LoadingState what="Loading assessments" />}
      {list.error && <ErrorState error={list.error} retry={list.reload} />}
      {list.data && rows.length === 0 && <EmptyState title="There is nothing to report yet." />}
      {rows.length > 0 && (
        <div className="sheet flex flex-wrap items-end gap-4 p-4">
          <div className="min-w-0 grow">
            <Select
              label="Assessment"
              value={id}
              onChange={(v) => setParams(v ? { id: v } : {})}
              options={[
                ['', 'Choose an assessment'],
                ...rows.map((a): [string, string] => [
                  a.id,
                  a.created_at ? `${a.title} (${a.id}, ${when(a.created_at)})` : a.id,
                ]),
              ]}
            />
          </div>
          <Select
            label="Format"
            value={format}
            onChange={setFormat}
            options={[
              ['html', 'HTML'],
              ['markdown', 'Markdown'],
              ['json', 'JSON'],
            ]}
          />
          <label className="inline-flex min-h-9 items-center gap-2 text-sm">
            <input
              type="checkbox"
              className="size-4 accent-accent"
              checked={host}
              onChange={(e) => setHost(e.target.checked)}
            />
            Include host and user name
          </label>
        </div>
      )}
      {id && <Preview key={`${id} ${format} ${host}`} id={id} format={format} host={host} />}
    </Page>
  )
}

const PREVIEW = 300_000

function Preview({ id, format, host }: { id: string; format: string; host: boolean }) {
  const [file, setFile] = useState<{ blob: Blob; text: string }>()
  const [error, setError] = useState<ApiError>()
  useEffect(() => {
    let live = true
    apiFile(
      `reports/${encodeURIComponent(id)}${query({ format, include_host: host ? 'true' : '' })}`,
    )
      .then(async (blob) => ({ blob, text: await blob.text() }))
      .then(
        (f) => live && setFile(f),
        (e: unknown) => live && setError(toError(e)),
      )
    return () => {
      live = false
    }
  }, [id, format, host])
  if (error) return <ErrorState error={error} />
  if (!file) return <LoadingState what="Creating the report" />
  const save = () => {
    const url = URL.createObjectURL(file.blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `instra-${id}.${EXT[format]}`
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 10_000)
  }
  return (
    <Section
      title="Preview"
      actions={
        <button type="button" className="btn btn-primary" onClick={save}>
          <Download size={15} aria-hidden />
          Download
        </button>
      }
    >
      <Notice title="Read the report before you share it">
        Known secret formats are removed on a best effort basis. File names and commands can still
        say something about your system.
      </Notice>
      {format === 'html' ? (
        // An empty sandbox gives the report no scripts, forms, links or access to this page.
        <iframe
          sandbox=""
          srcDoc={file.text}
          title="Report preview"
          className="h-[70vh] w-full rounded border border-line bg-white"
        />
      ) : (
        <>
          <pre
            className="mono sheet max-h-[70vh] overflow-auto p-4 whitespace-pre-wrap"
            tabIndex={0}
            role="region"
            aria-label="Report preview"
          >
            {file.text.slice(0, PREVIEW)}
          </pre>
          {file.text.length > PREVIEW && (
            <p className="hint">The preview shows the first part. The download is complete.</p>
          )}
        </>
      )}
    </Section>
  )
}
