import AxeBuilder from '@axe-core/playwright'
import { expect, test, type Page } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { start } from './instance'

test.describe.configure({ mode: 'serial' })

let app: Awaited<ReturnType<typeof start>>
let page: Page
const problems: string[] = []

test.beforeAll(async ({ browser }) => {
  app = await start()
  page = await (await browser.newContext({ acceptDownloads: true })).newPage()
  page.on('console', (m) => {
    if (m.type() === 'error' || /Content Security Policy/i.test(m.text())) problems.push(m.text())
  })
  page.on('pageerror', (e) => problems.push(String(e)))
  page.on('dialog', (d) => {
    problems.push(`dialog ${d.message()}`)
    void d.dismiss()
  })
  page.on('request', (r) => {
    const u = new URL(r.url())
    if (/^https?:$/.test(u.protocol) && u.origin !== new URL(app.url).origin)
      problems.push(`request to ${u.origin}`)
  })
})
test.afterAll(async () => {
  await page?.close()
  await app?.stop()
})

const title = (name: string | RegExp) => page.getByRole('heading', { level: 1, name })
const menu = (name: string) =>
  page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true })

async function inspect(file: string) {
  await menu('Inspect').click()
  await page.getByLabel(/Choose a shell script/).setInputFiles(app.p(file))
  await page.getByRole('button', { name: 'Inspect without running' }).click()
  await page.waitForURL(/assessments\/assessment-/)
}

async function snapshot(name: string) {
  await menu('Snapshots').click()
  await expect(page.getByLabel('Filesystem')).toBeChecked()
  await page.getByLabel('Name').fill(name)
  await page.getByRole('button', { name: 'Create snapshot' }).click()
  await page.waitForURL(/snapshots\/snapshot-/)
  await expect(title(name)).toBeVisible()
}

test('signs in with the link, which then stops working', async ({ browser }) => {
  await page.goto(app.url)
  await expect(title('Overview')).toBeVisible()
  expect(page.url()).not.toContain('token')
  await expect(page.getByText('Nothing is recorded yet.')).toBeVisible()
  const other = await (await browser.newContext()).newPage()
  await other.goto(app.url)
  await expect(other.getByRole('alert')).toBeVisible()
  await expect(other.getByRole('heading', { name: 'Open your sign-in link' })).toBeVisible()
  await other.close()
})

test('inspects a script and links findings to source', async () => {
  await inspect('install.sh')
  await expect(title('install.sh')).toBeVisible()
  await expect(page.getByRole('region', { name: 'Only known at run time' })).toBeVisible()
  await page
    .getByRole('region', { name: 'Findings', exact: true })
    .locator('details')
    .first()
    .click()
  await page.locator('details[open]').getByRole('button', { name: /^ev-/ }).first().click()
  const panel = page.getByRole('complementary', { name: 'Selected evidence' })
  await expect(panel).toBeFocused()
  await expect(panel).toContainText(/install\.sh:\d/)
  await expect(page.getByText('<img src=x onerror=alert(1)>').first()).toBeVisible()
})

test('inspects a package and searches its files', async () => {
  await inspect('demo.deb')
  await expect(page.getByRole('region', { name: 'Package', exact: true })).toContainText('libc6')
  const files = page.getByRole('region', { name: 'Files in the package' }).first()
  await files.getByRole('button', { name: 'Show more' }).click()
  await expect(files.getByRole('status')).toContainText('Showing 153 of 153')
  await files.getByLabel('Search paths').fill('demo.service')
  await expect(files.getByRole('status')).toContainText('Showing 1 of 1')
})

test('records two snapshots and relates the changes to the script', async () => {
  await snapshot('before')
  app.change()
  await snapshot('after')
  await menu('Changes').click()
  const against = page.getByLabel('Relate to an artifact')
  await expect(against.locator('option')).toHaveCount(3)
  const option = await against.locator('option', { hasText: 'install.sh' }).getAttribute('value')
  await against.selectOption(option)
  await page.getByRole('button', { name: 'Compare', exact: true }).click()
  await page.waitForURL(/assessments\/assessment-/)
  const c = page.getByRole('region', { name: 'Comparison' })
  await expect(c.getByRole('list', { name: 'Relation to the artifact' })).toContainText(
    '2 consistent',
  )
  await page.getByLabel('Class').selectOption('OBSERVED')
  await expect(page.getByRole('table', { name: 'Evidence' })).toContainText('root/bin/demo')
})

test('checks rules and shows findings', async () => {
  await menu('Rules').click()
  await expect(page.getByText('INS-PRIV-001')).toBeVisible()
  await page.getByLabel('Rule file (YAML)').fill('schema: 1\nrules:\n  - id: 7\n')
  await page.getByRole('button', { name: 'Check rules' }).click()
  await expect(page.getByText('Not accepted')).toBeVisible()
  await menu('Findings').click()
  await page.getByLabel('Level').selectOption('review')
  await expect(page.locator('summary').first()).toContainText('Review')
})

test('previews and downloads a report', async () => {
  await menu('Assessments').click()
  await page.getByRole('link', { name: 'install.sh' }).last().click()
  await page.getByRole('link', { name: 'Report', exact: true }).click()
  const frame = page.frameLocator('iframe[title="Report preview"]')
  await expect(frame.getByRole('heading', { level: 1 })).toBeVisible()
  // The report keeps its own style under the content security policy.
  const font = await frame.locator('body').evaluate((b) => getComputedStyle(b).fontFamily)
  expect(font).not.toMatch(/^"?(Times|serif)/)
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Download' }).click(),
  ])
  expect(download.suggestedFilename()).toMatch(/^instra-assessment-.*\.html$/)
  expect(readFileSync(await download.path(), 'utf8')).toContain('install.sh')
  for (const format of ['markdown', 'json']) {
    await page.getByLabel('Format').selectOption(format)
    await expect(page.getByRole('region', { name: 'Report preview' })).toContainText('install.sh')
  }
})

for (const theme of ['light', 'dark'] as const)
  test(`every page is accessible and fits in ${theme}`, async () => {
    test.setTimeout(120_000)
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.getByLabel('Theme').selectOption(theme)
    const links = async (list: string) => {
      await menu(list).click()
      await expect(title(list)).toBeVisible()
      await expect(
        page.getByRole('main').getByRole('table').getByRole('link').first(),
      ).toBeVisible()
      return page
        .getByRole('main')
        .getByRole('table')
        .getByRole('link')
        .evaluateAll((as) => as.map((a) => a.getAttribute('href') ?? ''))
    }
    const paths = [
      '/',
      '/inspect',
      '/packages',
      '/snapshots',
      '/changes',
      '/findings',
      '/assessments',
      '/rules',
      '/reports',
      '/settings',
      '/nowhere',
      ...(await links('Assessments')),
      ...(await links('Snapshots')),
    ]
    expect(paths.length).toBe(16)
    const bad: string[] = []
    for (const path of paths) {
      await page.goto(new URL(path, app.url).href)
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
      await expect(page.getByText(/^(Loading|Checking).*…$/)).toHaveCount(0)
      await page.locator('main details').evaluateAll((all) => {
        for (const d of all.slice(0, 5)) (d as HTMLDetailsElement).open = true
      })
      const { violations } = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'])
        .analyze()
      for (const v of violations) bad.push(`${path} ${v.id}: ${v.nodes[0]?.html}`)
      for (const width of [360, 768, 1440]) {
        await page.setViewportSize({ width, height: 900 })
        const over = await page.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        )
        if (over > 0) bad.push(`${path} is ${over} px too wide at ${width}`)
        const shots = process.env['SCREENSHOTS']
        if (shots)
          await page.screenshot({
            path: `${shots}/${theme}-${width}-${path.replace(/\W+/g, '_')}.png`,
          })
      }
    }
    expect(bad).toEqual([])
  })

test('works from the keyboard on a narrow screen', async () => {
  await page.setViewportSize({ width: 360, height: 800 })
  await page.goto(new URL('/', app.url).href)
  await expect(title('Overview')).toBeFocused()
  const button = page.getByRole('button', { name: 'Menu' })
  await button.focus()
  await page.keyboard.press('Enter')
  await expect(menu('Rules')).toBeVisible()
  await menu('Rules').focus()
  await page.keyboard.press('Enter')
  await expect(title('Rules')).toBeFocused()
  await expect(menu('Rules')).toBeHidden()
  await page.setViewportSize({ width: 1440, height: 900 })
})

test('deletes only after confirmation and names dependent comparisons', async () => {
  await menu('Snapshots').click()
  await page.getByRole('link', { name: 'before', exact: true }).click()
  await page.getByRole('button', { name: 'Delete' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('button', { name: 'Keep it' })).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await expect(page.getByRole('button', { name: 'Delete' })).toBeFocused()
  await page.keyboard.press('Enter')
  await dialog.getByRole('button', { name: 'Delete snapshot' }).click()
  await expect(dialog).toContainText(/assessment-/)
  await dialog.getByRole('button', { name: 'Delete snapshot and comparisons' }).click()
  await expect(title('Snapshots')).toBeVisible()
  await expect(page.getByRole('link', { name: 'after', exact: true })).toBeVisible()
  await expect(page.getByRole('link', { name: 'before', exact: true })).toHaveCount(0)
})

test('signs out', async () => {
  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page.getByRole('heading', { name: 'Open your sign-in link' })).toBeVisible()
  await page.goto(new URL('/', app.url).href)
  await expect(page.getByRole('heading', { name: 'Open your sign-in link' })).toBeVisible()
})

test('caused no script, policy or network problem', () => {
  // Chromium logs the 409 answer that the deletion test provokes on purpose,
  // and the refused reuse of the sign-in link happens in another page.
  expect(problems.filter((p) => !p.includes('409 (Conflict)'))).toEqual([])
})
