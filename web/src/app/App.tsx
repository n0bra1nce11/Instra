import {
  BookOpenCheck,
  Camera,
  FileSearch,
  FileText,
  GitCompareArrows,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  Package,
  ScrollText,
  Settings as Gear,
  X,
} from 'lucide-react'
import { Component, useEffect, useState, type ReactNode } from 'react'
import { NavLink, Route, Routes, useLocation } from 'react-router'
import { ApiError, hasKey, signIn, signOut, takeToken, whenSignedOut } from '../api/client'
import { toError } from '../api/hooks'
import { EmptyState, ErrorState, LoadingState, Page, Select } from '../components/ui'
import { AssessmentDetail } from '../pages/AssessmentDetail'
import { Assessments } from '../pages/Assessments'
import { Changes } from '../pages/Changes'
import { Findings } from '../pages/Findings'
import { Inspect } from '../pages/Inspect'
import { Overview } from '../pages/Overview'
import { Packages } from '../pages/Packages'
import { Reports } from '../pages/Reports'
import { Rules } from '../pages/Rules'
import { Settings } from '../pages/Settings'
import { SnapshotDetail } from '../pages/SnapshotDetail'
import { Snapshots } from '../pages/Snapshots'
import { useTheme, type Theme } from './theme'

const links = [
  ['/', 'Overview', LayoutDashboard],
  ['/inspect', 'Inspect', FileSearch],
  ['/packages', 'Packages', Package],
  ['/snapshots', 'Snapshots', Camera],
  ['/changes', 'Changes', GitCompareArrows],
  ['/findings', 'Findings', ListChecks],
  ['/assessments', 'Assessments', ScrollText],
  ['/rules', 'Rules', BookOpenCheck],
  ['/reports', 'Reports', FileText],
  ['/settings', 'Settings', Gear],
] as const

type Session = 'checking' | 'in' | 'out'

export function App() {
  const [session, setSession] = useState<Session>('checking')
  const [error, setError] = useState<ApiError>()
  useEffect(() => {
    whenSignedOut(() => setSession('out'))
    const enter = () => {
      const token = takeToken()
      if (!token) {
        setSession(hasKey() ? 'in' : 'out')
        return
      }
      setError(undefined)
      signIn(token).then(
        () => setSession('in'),
        (e: unknown) => {
          setError(toError(e))
          setSession(hasKey() ? 'in' : 'out')
        },
      )
    }
    enter()
    window.addEventListener('hashchange', enter) // a new link pasted into this tab
    return () => window.removeEventListener('hashchange', enter)
  }, [])
  if (session === 'checking')
    return (
      <main className="p-6">
        <LoadingState what="Signing in" />
      </main>
    )
  if (session === 'out') return <SignedOut error={error} />
  return <Shell />
}

function SignedOut({ error }: { error: ApiError | undefined }) {
  useEffect(() => {
    document.title = 'Sign in · Instra'
  }, [])
  return (
    <main className="mx-auto max-w-xl space-y-4 p-6 pt-[12vh]">
      <Brand />
      <h1>Open your sign-in link</h1>
      <p>
        Run <code>instra ui</code> in a terminal and open the link it prints. If it is already
        running, press Enter there for a new link.
      </p>
      <p className="hint">
        A link works once, for five minutes. Your session ends when Instra stops.
      </p>
      {error && <ErrorState error={error} />}
    </main>
  )
}

function Brand() {
  return (
    <span className="inline-flex items-center gap-2 text-lg font-semibold tracking-tight">
      <img src="/icon.svg" width={26} height={26} alt="" />
      Instra
    </span>
  )
}

function Shell() {
  const [open, setOpen] = useState(false)
  const [theme, setTheme] = useTheme()
  const { pathname } = useLocation()
  useEffect(() => {
    if (!open) return
    const close = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false)
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [open])
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[14rem_minmax(0,1fr)]">
      <a
        href="#content"
        className="btn btn-primary absolute top-2 left-2 z-20 -translate-y-20 focus:translate-y-0"
      >
        Skip to content
      </a>
      <header className="border-b border-line bg-surface lg:sticky lg:top-0 lg:h-screen lg:overflow-y-auto lg:border-r lg:border-b-0">
        <div className="flex items-center justify-between p-4">
          <Brand />
          <button
            type="button"
            className="btn lg:hidden"
            aria-expanded={open}
            aria-controls="navigation"
            onClick={() => setOpen(!open)}
          >
            {open ? <X size={16} aria-hidden /> : <Menu size={16} aria-hidden />}
            Menu
          </button>
        </div>
        <div id="navigation" className={`${open ? 'block' : 'hidden'} px-2 pb-4 lg:block`}>
          <nav aria-label="Main">
            <ul className="space-y-0.5">
              {links.map(([to, label, Icon]) => (
                <li key={to}>
                  <NavLink
                    to={to}
                    end={to === '/'}
                    onClick={() => setOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 rounded px-3 py-2 text-sm no-underline ${isActive ? 'bg-sunk font-semibold text-ink shadow-[inset_3px_0_0_var(--accent)]' : 'text-ink hover:bg-sunk'}`
                    }
                  >
                    <Icon size={16} aria-hidden />
                    {label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>
          <div className="mt-6 space-y-3 px-3">
            <Select
              label="Theme"
              value={theme}
              onChange={(v) => setTheme(v as Theme)}
              options={[
                ['system', 'Same as system'],
                ['light', 'Light'],
                ['dark', 'Dark'],
              ]}
            />
            <button
              type="button"
              className="btn w-full"
              onClick={() => void signOut().catch(() => undefined)}
            >
              <LogOut size={15} aria-hidden />
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main id="content" tabIndex={-1} className="min-w-0 p-4 outline-none sm:p-6 lg:p-8">
        <Boundary key={pathname}>
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/inspect" element={<Inspect />} />
            <Route path="/packages" element={<Packages />} />
            <Route path="/snapshots" element={<Snapshots />} />
            <Route path="/snapshots/:id" element={<SnapshotDetail />} />
            <Route path="/changes" element={<Changes />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/assessments" element={<Assessments />} />
            <Route path="/assessments/:id" element={<AssessmentDetail />} />
            <Route path="/rules" element={<Rules />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/settings" element={<Settings />} />
            <Route
              path="*"
              element={
                <Page title="Page not found">
                  <EmptyState title="There is no page at this address.">
                    Choose one from the menu.
                  </EmptyState>
                </Page>
              }
            />
          </Routes>
        </Boundary>
      </main>
    </div>
  )
}

/** Keeps the navigation usable if one page fails. */
class Boundary extends Component<{ children: ReactNode }, { error?: Error }> {
  override state: { error?: Error } = {}
  static getDerivedStateFromError(error: Error) {
    return { error }
  }
  override render() {
    if (!this.state.error) return this.props.children
    return (
      <ErrorState
        error={new ApiError(0, 'unexpected', 'This page could not be shown.')}
        retry={() => this.setState({})}
      />
    )
  }
}
