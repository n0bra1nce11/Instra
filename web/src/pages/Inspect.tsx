import { Page } from '../components/ui'
import { Upload } from '../components/Upload'

export function Inspect() {
  return (
    <Page
      title="Inspect"
      intro="See what an installer declares and could do before you run it. Instra reads the file. It never runs it, installs it or downloads anything."
    >
      <div className="max-w-2xl">
        <Upload
          noun="a shell script or .deb package"
          hint="The file goes to Instra on this computer and is deleted after the inspection. The result is stored."
        />
      </div>
      <p className="hint max-w-2xl">
        Static analysis can miss behaviour, and it can predict behaviour that never happens.
        Findings are reasons to look closer.
      </p>
    </Page>
  )
}
