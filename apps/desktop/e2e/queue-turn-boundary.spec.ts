/**
 * A queued prompt must remain local until the current inference turn settles.
 *
 * Hold the first streamed reply open after its first token. This gives the
 * composer a live, busy turn while the user queues a follow-up, then lets us
 * assert against the mock provider's real request log before and after the
 * held turn completes.
 */

import { expect, test, type Page } from './test'

import { type MockBackendFixture, setupMockBackend, waitForAppReady } from './fixtures'
import { MOCK_REPLY } from './mock-server'

const ACTIVE_PROMPT = 'E2E_QUEUE_TURN_BOUNDARY_ACTIVE'
const FIRST_QUEUED_PROMPT = 'E2E_QUEUE_TURN_BOUNDARY_FIRST_QUEUED'
const SECOND_QUEUED_PROMPT = 'E2E_QUEUE_TURN_BOUNDARY_SECOND_QUEUED'
const STEER_PROMPT = 'E2E_STEER_TURN_BOUNDARY_CORRECTION'

async function send(page: Page, text: string): Promise<void> {
  const composer = page.locator('[contenteditable="true"]').first()
  await composer.waitFor({ state: 'visible', timeout: 15_000 })
  await composer.click()
  await composer.type(text, { delay: 5 })
  await page.keyboard.press('Enter')
}

async function steer(page: Page, text: string): Promise<void> {
  const composer = page.locator('[contenteditable="true"]').first()

  await composer.click()
  await composer.type(text, { delay: 5 })
  await page.keyboard.press('Enter')
}

async function queue(page: Page, text: string): Promise<void> {
  const composer = page.locator('[contenteditable="true"]').first()

  await composer.click()
  await composer.type(text, { delay: 5 })
  await page.keyboard.press('Control+Enter')
}

async function transcriptMessageOrder(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const viewport = document.querySelector('[data-slot="aui_thread-viewport"]')
    if (!viewport) return []

    return Array.from(viewport.querySelectorAll<HTMLElement>('[data-role="user"], [data-role="assistant"]'))
      .map(message => message.textContent?.trim() ?? '')
      .filter(Boolean)
  })
}

function steerTurnOrder(messages: string[]): string[] {
  return messages.flatMap(message => {
    if (message.includes(ACTIVE_PROMPT)) return [ACTIVE_PROMPT]
    if (message.includes(STEER_PROMPT)) return [STEER_PROMPT]
    if (message.includes(MOCK_REPLY)) return [MOCK_REPLY]

    return []
  })
}

test.describe('queued prompt turn boundary', () => {
  let fixture: MockBackendFixture | null = null

  test.beforeEach(async () => {
    fixture = await setupMockBackend({
      mockServer: { holdFirstStreamForPrompt: ACTIVE_PROMPT }
    })
    await waitForAppReady(fixture, 120_000)
  })

  test.afterEach(async () => {
    await fixture?.cleanup()
    fixture = null
  })

  test('submits a queued prompt only after the active turn completes', async () => {
    const { mock, page } = fixture!

    await send(page, ACTIVE_PROMPT)
    await mock.waitForHeldStream()
    await queue(page, FIRST_QUEUED_PROMPT)
    await queue(page, SECOND_QUEUED_PROMPT)
    await expect(page.getByText('2 Queued')).toBeVisible()

    // The mock keeps the active SSE stream open, so a queued prompt has no
    // completed-turn boundary that could legitimately drain it. Wait past the
    // queue retry interval and assert the provider saw only the active turn.
    await page.waitForTimeout(1_000)
    expect(mock.receivedPrompts.filter(prompt => prompt === FIRST_QUEUED_PROMPT)).toHaveLength(0)
    expect(mock.receivedPrompts.filter(prompt => prompt === SECOND_QUEUED_PROMPT)).toHaveLength(0)
    await expect(page.locator('[data-slot="aui_thread-viewport"]')).not.toContainText(FIRST_QUEUED_PROMPT)
    await expect(page.locator('[data-slot="aui_thread-viewport"]')).not.toContainText(SECOND_QUEUED_PROMPT)

    mock.releaseHeldStream()
    await page.waitForFunction(
      expected => (document.querySelector('[data-slot="aui_thread-viewport"]')?.textContent ?? '').includes(expected),
      MOCK_REPLY,
      { timeout: 60_000 }
    )
    await expect.poll(() => mock.receivedPrompts.filter(prompt => prompt === FIRST_QUEUED_PROMPT)).toHaveLength(1)
    await expect.poll(() => mock.receivedPrompts.filter(prompt => prompt === SECOND_QUEUED_PROMPT)).toHaveLength(1)

    expect(
      mock.receivedPrompts.filter(prompt =>
        [ACTIVE_PROMPT, FIRST_QUEUED_PROMPT, SECOND_QUEUED_PROMPT].includes(prompt)
      )
    ).toEqual([ACTIVE_PROMPT, FIRST_QUEUED_PROMPT, SECOND_QUEUED_PROMPT])
  })

  test('places a steer prompt before the reply it redirects', async () => {
    const { mock, page } = fixture!

    await send(page, ACTIVE_PROMPT)
    await mock.waitForHeldStream()
    await steer(page, STEER_PROMPT)
    mock.releaseHeldStream()

    await page.waitForFunction(
      expected => (document.querySelector('[data-slot="aui_thread-viewport"]')?.textContent ?? '').includes(expected),
      MOCK_REPLY,
      { timeout: 60_000 }
    )

    expect(steerTurnOrder(await transcriptMessageOrder(page))).toEqual([ACTIVE_PROMPT, STEER_PROMPT, MOCK_REPLY])
  })
})