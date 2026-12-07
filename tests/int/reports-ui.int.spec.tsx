// @vitest-environment jsdom

import { act, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import type { AdminViewServerProps } from 'payload'
import { afterEach, describe, expect, it, vi } from 'vitest'
import ReportsView from '../../src/components/ReportsView'

vi.mock('@payloadcms/next/templates', () => ({
  DefaultTemplate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))
vi.mock('@payloadcms/ui', () => ({
  Gutter: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  Banner: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  Button: ({
    children,
    buttonStyle: _style,
    ...props
  }: {
    children: ReactNode
    buttonStyle?: string
  }) => {
    void _style
    return <button {...props}>{children}</button>
  },
}))

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('reports downloads', () => {
  it('downloads each report and shows progress, errors, and a working retry', async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    const createObjectURL = vi.fn(() => 'blob:report')
    const revokeObjectURL = vi.fn()
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL })
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    const container = document.createElement('div')
    const root = createRoot(container)
    try {
      await act(async () =>
        root.render(
          <ReportsView
            {...({
              payload: { config: { routes: { api: '/custom-api' } } },
              initPageResult: { req: {}, permissions: {}, visibleEntities: {} },
            } as unknown as AdminViewServerProps)}
          />,
        ),
      )
      const buttons = [...container.querySelectorAll('button')]
      expect(buttons.map(({ textContent }) => textContent)).toEqual([
        'Export assets CSV',
        'Export vulnerabilities CSV',
        'Export management CSV',
        'Export vulnerability audit CSV',
        'Export CISA inventory CSV',
      ])
      const paths = [
        'export-csv',
        'export-vulnerabilities-csv',
        'export-vulnerability-management-csv',
        'export-vulnerability-audit-csv',
        'export-inventory-csv?includeVirtual=true',
      ]
      for (let index = 0; index < buttons.length; index++) {
        let finish!: (value: unknown) => void
        fetch.mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              finish = resolve
            }),
        )
        await act(async () => buttons[index].click())
        expect(buttons[index].disabled).toBe(true)
        expect(container.textContent).toContain('Preparing your report.')
        await act(async () => finish({ ok: true, blob: async () => new Blob(['id\r\n']) }))
        expect(fetch).toHaveBeenLastCalledWith(`/custom-api/assets/${paths[index]}`)
        expect(buttons[index].disabled).toBe(false)
        expect(container.textContent).toContain('Report downloaded.')
      }
      expect(click).toHaveBeenCalledTimes(5)
      expect(revokeObjectURL).toHaveBeenCalledTimes(5)
      fetch.mockResolvedValueOnce({ ok: false })
      await act(async () => buttons[1].click())
      expect(container.querySelector('[role="alert"]')?.textContent).toContain('try again')
      expect(buttons[1].disabled).toBe(false)
      fetch.mockResolvedValueOnce({ ok: true, blob: async () => new Blob(['cve\r\n']) })
      await act(async () => buttons[1].click())
      expect(container.querySelector('[role="alert"]')).toBeNull()
      expect(click).toHaveBeenCalledTimes(6)
    } finally {
      await act(async () => root.unmount())
    }
  })

  it('uses the default API route when none is configured', async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
    const fetch = vi.fn(async () => ({ ok: true, blob: async () => new Blob(['id\r\n']) }))
    vi.stubGlobal('fetch', fetch)
    vi.stubGlobal('URL', { createObjectURL: () => 'blob:report', revokeObjectURL: vi.fn() })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    const container = document.createElement('div')
    const root = createRoot(container)

    try {
      await act(async () =>
        root.render(
          <ReportsView
            {...({
              payload: { config: { routes: { api: '' } } },
              initPageResult: { req: {}, permissions: {}, visibleEntities: {} },
            } as unknown as AdminViewServerProps)}
          />,
        ),
      )
      await act(async () => container.querySelector('button')?.click())
      expect(fetch).toHaveBeenCalledWith('/api/assets/export-csv')
    } finally {
      await act(async () => root.unmount())
    }
  })
})
