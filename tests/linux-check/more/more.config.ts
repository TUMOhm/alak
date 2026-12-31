// Throwaway: the console suite in one other browser.
import { devices } from '@playwright/test';
import base from './playwright.config';
const b = process.env.BROWSER_NAME || 'firefox';
export default { ...base, retries: 0, reporter: 'list', projects: [{ name: b, testDir: './e2e', use: { ...devices[b === 'webkit' ? 'Desktop Safari' : b === 'firefox' ? 'Desktop Firefox' : 'Desktop Chrome'] } }] };
