import { Link } from 'react-router'
import { AssessmentList } from '../components/AssessmentList'
import { EmptyState, Page } from '../components/ui'

export function Assessments() {
  return (
    <Page title="Assessments" intro="Every stored inspection and comparison, newest first.">
      <AssessmentList>
        <EmptyState title="Nothing has been assessed yet.">
          <Link to="/inspect">Inspect a script or package</Link>, or{' '}
          <Link to="/snapshots">create a snapshot</Link>.
        </EmptyState>
      </AssessmentList>
    </Page>
  )
}
