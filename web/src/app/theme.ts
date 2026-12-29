import { useEffect, useState } from 'react'

export type Theme = 'system' | 'light' | 'dark'
const KEY = 'instra.theme'
const dark = () => window.matchMedia('(prefers-color-scheme: dark)')

function stored(): Theme {
  const t = localStorage.getItem(KEY)
  return t === 'light' || t === 'dark' ? t : 'system'
}

export function applyTheme(t: Theme = stored()) {
  document.documentElement.dataset['theme'] =
    t === 'system' ? (dark().matches ? 'dark' : 'light') : t
}

export function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setTheme] = useState(stored)
  useEffect(() => {
    if (theme === 'system') localStorage.removeItem(KEY)
    else localStorage.setItem(KEY, theme)
    applyTheme(theme)
    const m = dark()
    const follow = () => applyTheme(theme)
    m.addEventListener('change', follow)
    return () => m.removeEventListener('change', follow)
  }, [theme])
  return [theme, setTheme]
}
