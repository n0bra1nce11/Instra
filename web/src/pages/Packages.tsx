import { AssessmentList } from '../components/AssessmentList'
import { EmptyState, Page, Section } from '../components/ui'
import { Upload } from '../components/Upload'

export function Packages() {
  return (
    <Page
      title="Packages"
      intro="Debian packages you have inspected: what they declare, the files they contain and what their maintainer scripts could do."
    >
      <Section title="Inspected packages">
        <AssessmentList kind="package">
          <EmptyState title="No package has been inspected yet." />
        </AssessmentList>
      </Section>
      <Section title="Inspect another package">
        <div className="max-w-2xl">
          <Upload
            accept=".deb"
            noun="a .deb package"
            hint="Nothing is installed or unpacked to disk."
          />
        </div>
      </Section>
    </Page>
  )
}
