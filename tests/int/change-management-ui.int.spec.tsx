// @vitest-environment jsdom

import { act, createElement, type ReactNode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => ({
  authenticatedAdminUser: vi.fn(),
  findChangeConflicts: vi.fn(),
  documentID: undefined as string | undefined,
  initialStatus: undefined as string | undefined,
  savedName: undefined as string | undefined,
  setValue: vi.fn(),
  showError: false,
  site: undefined as string | undefined,
  value: null as string | null,
}))

vi.mock('@payloadcms/ui', async () => {
  const { createElement } = await import('react')
  return {
    Banner: ({ children }: { children: ReactNode }) => createElement('aside', null, children),
    Button: ({ children, url }: { children: ReactNode; url: string }) =>
      createElement('a', { href: url }, children),
    Link: ({ children, href }: { children: ReactNode; href: string }) =>
      createElement('a', { href }, children),
    SelectField: ({ field }: { field: { options?: { label: string; value: string }[] } }) =>
      createElement(
        'select',
        null,
        ...(field.options || []).map(({ label, value }) =>
          createElement('option', { key: value, value }, label),
        ),
      ),
    SelectInput: ({
      label,
      onChange,
      options,
      readOnly,
      value,
    }: {
      label: string
      onChange: (value: { value: string } | null) => void
      options: { label: string; value: string }[]
      readOnly?: boolean
      value?: string
    }) =>
      createElement(
        'label',
        null,
        label,
        createElement(
          'select',
          {
            'aria-label': label,
            disabled: readOnly,
            onChange: (event: { target: { value: string } }) =>
              onChange(event.target.value ? { value: event.target.value } : null),
            value: value ?? '',
          },
          createElement('option', { value: '' }, 'Select'),
          ...options.map(({ label: optionLabel, value: optionValue }) =>
            createElement('option', { key: optionValue, value: optionValue }, optionLabel),
          ),
        ),
      ),
    useConfig: () => ({ config: { routes: { api: '/api' } } }),
    useDocumentInfo: () => ({ id: state.documentID }),
    useField: () => ({
      setValue: state.setValue,
      showError: state.showError,
      value: state.value,
    }),
    useFormFields: (
      select: (fields: [Record<string, { value?: unknown; initialValue?: unknown }>]) => unknown,
    ) =>
      select([
        {
          site: { value: state.site },
          assigneeName: { value: state.savedName },
          status: { initialValue: state.initialStatus },
        },
      ]),
  }
})

vi.mock('@/application/changeScope', () => ({
  findChangeConflicts: state.findChangeConflicts,
}))
vi.mock('@/integrations/payload/adminUser', () => ({
  authenticatedAdminUser: state.authenticatedAdminUser,
}))

import ChangeAssigneeField from '@/components/Changes/ChangeAssigneeField'
import ChangeHistory from '@/components/Changes/ChangeHistory'
import ChangeListFilters from '@/components/Changes/ChangeListFilters'
import ChangeStatusField from '@/components/Changes/ChangeStatusField'

let root: Root
let container: HTMLDivElement

const renderAssignee = async (readOnly = false) => {
  await act(async () => {
    root.render(
      createElement(ChangeAssigneeField, {
        field: { label: 'Assigned to' },
        path: 'assignee',
        readOnly,
      } as never),
    )
  })
}

const renderHistory = (props: unknown) =>
  (ChangeHistory as unknown as (props: never) => Promise<ReactNode>)(props as never)

const flushFetch = async () => {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
    await Promise.resolve()
  })
}

beforeEach(() => {
  state.authenticatedAdminUser.mockReset()
  state.findChangeConflicts.mockReset()
  state.setValue.mockReset()
  state.documentID = undefined
  state.initialStatus = undefined
  state.savedName = undefined
  state.showError = false
  state.site = undefined
  state.value = null
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
})

afterEach(async () => {
  await act(async () => root.unmount())
  container.remove()
  delete (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT
  vi.unstubAllGlobals()
})

describe('change management admin UI', () => {
  it('loads eligible assignees and preserves a saved assignee no longer eligible', async () => {
    state.site = 'site-1'
    state.value = 'former-user'
    state.savedName = 'Former operator'
    let resolveRequest!: (response: {
      ok: boolean
      json: () => Promise<{ id: string; name: string }[]>
    }) => void
    const pending = new Promise<{
      ok: boolean
      json: () => Promise<{ id: string; name: string }[]>
    }>((resolve) => {
      resolveRequest = resolve
    })
    const fetch = vi.fn(() => pending)
    vi.stubGlobal('fetch', fetch)

    await renderAssignee()
    expect(container.textContent).toContain('Loading eligible assignees')
    await act(async () =>
      resolveRequest({
        ok: true,
        json: async () => [{ id: 'current-user', name: 'Current operator' }],
      }),
    )

    expect(fetch).toHaveBeenCalledWith(
      '/api/changes/assignees?site=site-1',
      expect.objectContaining({ cache: 'no-store' }),
    )
    expect(container.querySelector('option[value="former-user"]')?.textContent).toBe(
      'Former operator',
    )
    expect(container.textContent).toContain('no longer has write access')
    expect(container.querySelector('select')?.disabled).toBe(false)

    await act(async () => {
      const select = container.querySelector('select')!
      select.value = 'current-user'
      select.dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(state.setValue).toHaveBeenCalledWith('current-user')
  })

  it('shows missing-site, read-only, empty, and failed assignee states', async () => {
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await renderAssignee()
    expect(container.textContent).toContain('Select a production site first.')
    expect(container.querySelector('select')?.disabled).toBe(true)
    expect(fetch).not.toHaveBeenCalled()

    state.site = 'site-1'
    await renderAssignee(true)
    expect(container.textContent).not.toContain('Loading eligible assignees')
    expect(fetch).not.toHaveBeenCalled()

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, json: async () => [] })),
    )
    await renderAssignee()
    await flushFetch()
    expect(container.textContent).toContain('No users have write access')

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: false, json: async () => [] })),
    )
    state.site = 'site-2'
    await renderAssignee()
    await flushFetch()
    expect(container.textContent).toContain('Could not load assignees')
    expect(container.querySelector('[role="alert"]')).not.toBeNull()
  })

  it('ignores a failed response after the site request was aborted', async () => {
    state.site = 'site-1'
    let rejectRequest!: (error: Error) => void
    const pending = new Promise((_resolve, reject) => {
      rejectRequest = reject
    })
    const fetch = vi
      .fn()
      .mockImplementationOnce(() => pending)
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
    vi.stubGlobal('fetch', fetch)

    await renderAssignee()
    state.site = 'site-2'
    await renderAssignee()
    await act(async () => rejectRequest(new Error('aborted request')))
    await flushFetch()

    expect(
      (fetch.mock.calls[0] as unknown as [string, { signal: AbortSignal }])[1].signal.aborted,
    ).toBe(true)
    expect(container.querySelector('[role="alert"]')).toBeNull()
  })

  it('limits status choices to the current stage and its allowed transitions', () => {
    state.documentID = 'change-existing'
    state.initialStatus = 'review'
    const existing = renderToStaticMarkup(
      createElement(ChangeStatusField, {
        field: { label: 'Status', options: [] },
        path: 'status',
      } as never),
    )
    expect(existing).toContain('Awaiting approval')
    expect(existing).toContain('Draft')
    expect(existing).not.toContain('Closed')

    state.documentID = undefined
    state.initialStatus = 'unknown'
    const newRecord = renderToStaticMarkup(
      createElement(ChangeStatusField, {
        field: { label: 'Status', options: [] },
        path: 'status',
      } as never),
    )
    expect(newRecord).toContain('Draft')
    expect(newRecord).not.toContain('Review')
  })

  it('renders overlapping windows and readable audit history', async () => {
    state.findChangeConflicts.mockResolvedValue({
      docs: [
        {
          id: 'overlap',
          changeNumber: 'CHG-1',
          title: 'Packaging update',
          plannedStart: '2026-11-30T09:00:00.000Z',
          plannedEnd: '2026-11-30T10:00:00.000Z',
        },
        { id: 'undated', changeNumber: 'CHG-2', title: 'Other work' },
      ],
      totalDocs: 3,
    })
    const req = {
      user: { id: 'reader' },
      payload: {
        config: { routes: { admin: '/admin' } },
        find: vi.fn().mockResolvedValue({
          docs: [
            {
              id: 'created',
              action: 'create',
              actorName: 'Planner',
              actorID: 'user-1',
              changes: null,
              createdAt: '2026-11-30T08:00:00.000Z',
            },
            {
              id: 'approved',
              action: 'update',
              actorID: 'user-123456',
              changes: { status: { after: 'review' }, cancellationReason: { after: 'Withdrawn' } },
              createdAt: '2026-11-30T09:00:00.000Z',
            },
            {
              id: 'returned',
              action: 'update',
              changes: { status: { after: 'unknown' }, returnReason: { after: 'Revise the plan' } },
              createdAt: '2026-11-30T10:00:00.000Z',
            },
          ],
          totalDocs: 4,
        }),
      },
    }

    const html = renderToStaticMarkup(
      await renderHistory({
        id: 'change-1',
        req,
        siblingData: {
          site: 'site-1',
          status: 'scheduled',
          plannedStart: '2026-11-30T09:00:00.000Z',
          plannedEnd: '2026-11-30T10:00:00.000Z',
        },
      } as never),
    )

    expect(state.findChangeConflicts).toHaveBeenCalledOnce()
    expect(html).toContain('Overlapping change windows')
    expect(html).toContain('CHG-1: Packaging update')
    expect(html).toContain('/admin/collections/changes/overlap')
    expect(html).toContain('3 visible overlaps in total')
    expect(html).toContain('CHG-2: Other work')
    expect(html).toContain('Planner')
    expect(html).toContain('User 123456')
    expect(html).toContain('System')
    expect(html).toContain('created the change')
    expect(html).toContain('set status to')
    expect(html).toContain('Withdrawn')
    expect(html).toContain('Revise the plan')
    expect(html).toContain('Showing the latest 3 entries')
  })

  it('handles unavailable history and avoids conflict queries when not applicable', async () => {
    const req = {
      user: { id: 'reader' },
      payload: {
        find: vi.fn().mockResolvedValue({ docs: [], totalDocs: 0 }),
      },
    }
    expect(await renderHistory({ id: undefined, req, siblingData: {} })).toBeNull()
    expect(await renderHistory({ id: 'change-1', req: { ...req, user: undefined } })).toBeNull()

    const html = renderToStaticMarkup(
      await renderHistory({
        id: 'change-1',
        req,
        siblingData: { site: 'site-1', status: 'closed' },
      } as never),
    )
    expect(state.findChangeConflicts).not.toHaveBeenCalled()
    expect(html).toContain('No history is available.')
    expect(html).not.toContain('Overlapping change windows')
  })

  it('renders change list filters only for an authenticated admin user', async () => {
    const payload = { config: { routes: { admin: '/admin' } } }
    state.authenticatedAdminUser.mockResolvedValueOnce(null)
    expect(await ChangeListFilters({ payload } as never)).toBeNull()

    state.authenticatedAdminUser.mockResolvedValueOnce({ id: 'user 1' })
    const html = renderToStaticMarkup(await ChangeListFilters({ payload } as never))
    expect(html).toContain('All changes')
    expect(html).toContain('Assigned to me')
    expect(html).toContain('where%5Bassignee%5D%5Bequals%5D=user+1')
    expect(html).toContain('Awaiting approval')
    expect(html).toContain('where%5Bstatus%5D%5Bequals%5D=review')
    expect(html).toContain('Upcoming by line')
    expect(html).toContain('where%5Band%5D%5B0%5D%5Bstatus%5D%5Bin%5D')
  })
})
