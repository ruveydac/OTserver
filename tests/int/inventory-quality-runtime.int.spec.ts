import { describe, expect, it, vi } from 'vitest'

import { inventoryQualityRows, inventoryQualitySummary } from '@/application/inventoryQuality'

describe('inventory quality pagination', () => {
  it('pages definitions, tags, physical and virtual records, services and interface evidence', async () => {
    const calls = new Map<string, number>()
    const page = (collection: string, docs: unknown[]) => {
      const count = calls.get(collection) || 0
      calls.set(collection, count + 1)
      return count ? [] : docs
    }
    const records = Array.from({ length: 100 }, (_, index) => ({
      id: `a-${index}`,
      name: `Asset ${index}`,
      site: 'site',
      assetClass: 'class',
      manualTags: ['tag-0', 'tag-0'],
      customFields: { 'field-0': 'hostname.example' },
    }))
    const find = vi.fn(async ({ collection }: { collection: string; overrideAccess?: boolean }) => {
      if (collection === 'tag-groups') return { docs: [{ id: 'group' }] }
      if (collection === 'sites') return { docs: [{ id: 'site', name: 'Plant' }] }
      if (collection === 'asset-classes') return { docs: [{ id: 'class', name: 'PLC' }] }
      const items =
        collection === 'asset-fields'
          ? Array.from({ length: 100 }, (_, index) => ({
              id: `field-${index}`,
              inventoryEquivalent: 'hostname',
            }))
          : collection === 'tags'
            ? Array.from({ length: 100 }, (_, index) => ({
                id: `tag-${index}`,
                name: `Tag ${index}`,
              }))
            : collection === 'assets'
              ? records
              : collection === 'virtual-systems'
                ? records.map((record) => ({ ...record, services: [{ port: 443 }] }))
                : collection === 'service-bindings'
                  ? Array.from({ length: 100 }, (_, index) => ({
                      id: `service-${index}`,
                      asset: index === 0 ? 'a-0' : undefined,
                    }))
                  : collection === 'network-endpoints'
                    ? Array.from({ length: 100 }, (_, index) => ({
                        id: `endpoint-${index}`,
                        asset: index === 0 ? 'a-0' : undefined,
                      }))
                    : collection === 'asset-observations'
                      ? Array.from({ length: 100 }, (_, index) => ({
                          id: `observation-${index}`,
                          asset: index < 2 ? 'a-0' : undefined,
                          observedAt: index === 0 ? '2026-01-01' : '2026-02-01',
                          source: 'snmp',
                          ports: [
                            null,
                            {},
                            { key: 'if-1', portId: 'eth0', vlans: [100, -1, 'bad'] },
                          ],
                        }))
                      : []
      return { docs: page(collection, items) }
    })
    const rows = []
    for await (const row of inventoryQualityRows({
      payload: { find } as never,
      user: { id: 'reader' } as never,
      includeDetails: true,
    }))
      rows.push(row)
    expect(rows).toHaveLength(200)
    expect(rows[0]).toMatchObject({
      assetClassName: 'PLC',
      criticality: ['Tag 0'],
      siteName: 'Plant',
      statuses: { hostname: 'recorded', services: 'recorded' },
      observedVlans: ['eth0 (snmp), observed 2026-02-01: 100'],
    })
    expect(rows[100]).toMatchObject({ kind: 'virtual', endpoints: [], observedVlans: [] })
    for (const collection of [
      'asset-fields',
      'tags',
      'assets',
      'network-endpoints',
      'service-bindings',
      'asset-observations',
      'virtual-systems',
    ])
      expect(calls.get(collection)).toBe(2)
    expect(find.mock.calls.every(([args]) => args.overrideAccess === false)).toBe(true)
  })

  it('returns no percentage when the user has no active records', async () => {
    const payload = { find: vi.fn(async () => ({ docs: [] })) }
    expect(await inventoryQualitySummary({ payload: payload as never })).toMatchObject({
      assets: 0,
      documented: 0,
      total: 0,
      percentage: null,
    })
  })

  it('caches the summary per user and expires it', async () => {
    vi.useFakeTimers()
    try {
      const payload = { find: vi.fn(async () => ({ docs: [] })) }
      const user = { id: 'summary-cache-user' } as never
      await inventoryQualitySummary({ payload: payload as never, user })
      const scans = payload.find.mock.calls.length
      expect(scans).toBeGreaterThan(0)
      await inventoryQualitySummary({ payload: payload as never, user })
      expect(payload.find.mock.calls.length).toBe(scans)
      await inventoryQualitySummary({
        payload: payload as never,
        user: { id: 'summary-cache-other' } as never,
      })
      expect(payload.find.mock.calls.length).toBeGreaterThan(scans)
      vi.advanceTimersByTime(60_001)
      await inventoryQualitySummary({ payload: payload as never, user })
      expect(payload.find.mock.calls.length).toBeGreaterThan(scans * 2)
    } finally {
      vi.useRealTimers()
    }
  })
})
