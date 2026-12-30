import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { overview } from '../test/data'
import { Fail, open, serve } from '../test/server'

describe('sign-in', () => {
  it('exchanges the token once and removes it from the address', async () => {
    const calls = serve({ 'POST session': { key: 'secret-key' }, 'GET overview': overview })
    open('/#token=abc', false)
    await screen.findByRole('heading', { name: 'Overview', level: 1 })
    expect(location.hash).toBe('')
    expect(calls.filter((c) => c.path === 'session')).toHaveLength(1)
    expect(calls[0]?.body).toEqual({ token: 'abc' })
    await waitFor(() =>
      expect(calls.find((c) => c.path === 'overview')?.headers['X-Instra-Key']).toBe('secret-key'),
    )
  })

  it('explains an expired link', async () => {
    serve({ 'POST session': new Fail(401, 'invalid_token', 'the sign-in link is invalid') })
    open('/#token=old', false)
    expect(await screen.findByRole('alert')).toHaveTextContent('sign-in link is invalid')
    expect(location.hash).toBe('')
  })

  it('shows how to sign in when the session has ended', async () => {
    serve({ 'GET overview': new Fail(401, 'unauthenticated', 'ended') })
    open('/')
    expect(
      await screen.findByRole('heading', { name: 'Open your sign-in link' }),
    ).toBeInTheDocument()
    expect(sessionStorage.getItem('instra.key')).toBeNull()
  })

  it('signs out', async () => {
    const calls = serve({ 'GET overview': overview, 'DELETE session': undefined })
    open('/')
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }))
    await screen.findByRole('heading', { name: 'Open your sign-in link' })
    expect(calls.at(-1)?.method).toBe('DELETE')
  })
})

describe('shell', () => {
  it('reaches every page from the menu and names each one', async () => {
    serve({ 'GET ': new Fail(500, 'internal', 'broken') })
    open('/')
    const nav = await screen.findByRole('navigation', { name: 'Main' })
    const links = within(nav).getAllByRole('link')
    expect(links).toHaveLength(10)
    for (const link of [...links.slice(1), links[0] as HTMLElement]) {
      await userEvent.click(link)
      const name = link.textContent
      expect(await screen.findByRole('heading', { name, level: 1 })).toHaveFocus()
      expect(document.title).toBe(`${name} · Instra`)
    }
  })

  it('has a skip link first and remembers the theme', async () => {
    serve({ 'GET overview': overview })
    open('/')
    const skip = await screen.findByRole('link', { name: 'Skip to content' })
    expect(skip).toHaveAttribute('href', '#content')
    await userEvent.selectOptions(screen.getByLabelText('Theme'), 'dark')
    await waitFor(() => expect(document.documentElement.dataset['theme']).toBe('dark'))
    expect(localStorage.getItem('instra.theme')).toBe('dark')
  })

  it('opens and closes the menu with the keyboard', async () => {
    serve({ 'GET overview': overview })
    open('/')
    const menu = await screen.findByRole('button', { name: 'Menu' })
    menu.focus()
    await userEvent.keyboard('{Enter}')
    expect(menu).toHaveAttribute('aria-expanded', 'true')
    await userEvent.keyboard('{Escape}')
    expect(menu).toHaveAttribute('aria-expanded', 'false')
  })

  it('handles unknown addresses', async () => {
    serve({})
    open('/nowhere')
    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
  })
})
