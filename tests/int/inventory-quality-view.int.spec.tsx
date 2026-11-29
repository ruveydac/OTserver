import { createElement, type ReactNode } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

import InventoryQualityView from '@/components/InventoryQualityView'

vi.mock('@payloadcms/next/templates', () => ({
  DefaultTemplate: ({ children }: { children: ReactNode }) => createElement('div', null, children),
}))
vi.mock('@payloadcms/ui', () => ({
  Gutter: ({ children }: { children: ReactNode }) => createElement('div', null, children),
  Link: ({ children, href }: { children: ReactNode; href: string }) =>
    createElement('a', { href }, children),
  Button: ({ children }: { children: ReactNode }) => createElement('button', null, children),
}))

describe('inventory quality view', () => {
  it('renders site-scoped counts, review guidance, export and paginated records', async () => {
    const records = Array.from({ length: 51 }, (_, index) => ({
      id: `asset-${index}`,
      name: `Asset ${index}`,
      site: 'site-1',
      assetClass: 'class-1',
      inventoryReviewedAt: index === 0 ? '2020-01-01T00:00:00.000Z' : null,
      inventoryReviewDue: index === 0 ? '2020-02-01T00:00:00.000Z' : null,
      customFields: index === 50 ? { 'backup-1': 'Daily', 'backup-2': 'Weekly' } : {},
    }))
    const find = vi.fn(async ({ collection }: { collection: string }) => ({
      docs:
        collection === 'sites'
          ? [{ id: 'site-1', name: 'Plant' }]
          : collection === 'asset-fields'
            ? [
                { id: 'backup-1', inventoryEquivalent: 'backupDetails' },
                { id: 'backup-2', inventoryEquivalent: 'backupDetails' },
              ]
            : collection === 'assets'
              ? records
              : [],
    }))
    const payload = { find, config: { routes: { admin: '/admin', api: '/api' } } }
    const props = {
      payload,
      searchParams: { site: 'site-1', page: '2' },
      initPageResult: { req: { user: { id: 'reader' } }, permissions: {}, visibleEntities: {} },
    }
    const html = renderToStaticMarkup(await InventoryQualityView(props as never))
    const text = html.replaceAll('<!-- -->', '')
    expect(text).toContain('50 have no recorded inventory review')
    expect(text).toContain('1 has an overdue review')
    expect(html).toContain('Asset 50')
    expect(html).toContain('Conflicting mapped custom values: Backup frequency / type')
    expect(html).not.toContain('Asset 0</a>')
    expect(html).toContain('includeVirtual=true')
    expect(html).toContain('Previous page')
    expect(find).toHaveBeenCalledWith(expect.objectContaining({ overrideAccess: false }))

    const unavailable = renderToStaticMarkup(
      await InventoryQualityView({ ...props, searchParams: { site: 'foreign' } } as never),
    )
    expect(unavailable).toContain('This site is not available to you.')
    expect(unavailable).not.toContain('Export CISA inventory CSV')
  })
})
