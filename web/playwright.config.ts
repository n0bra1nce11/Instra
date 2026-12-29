import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: 'e2e',
  workers: 1, // the tests share one disposable instance and build on each other
  timeout: 60_000,
  forbidOnly: !!process.env['CI'],
  reporter: 'list',
  use: {
    actionTimeout: 5_000,
    locale: 'en-GB',
    timezoneId: 'UTC',
    launchOptions: { executablePath: process.env['CHROMIUM'] ?? '/usr/bin/chromium' },
  },
})
