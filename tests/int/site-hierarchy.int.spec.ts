import config from '@/payload.config'
import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { createLocalReq, getPayload, type Payload, type Where } from 'payload'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  defaultSiteTypes,
  enforceSiteType,
  initializeSiteTypes,
  isa95Elements,
  siteTypeField,
} from '../../src/collections/SiteTypes'
import { filterSiteParents } from '../../src/collections/Sites'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import { performIdentityAction } from '../../src/identity/actions'
import { parseAssetSearch } from '../../src/search/assetLucene'
import { whereToLucene } from '../../src/search/whereToLucene'
import { purdueLabel } from '../../src/domain/purdue'
import PurdueView from '../../src/components/PurdueView'
import LifecycleReviewView from '../../src/components/LifecycleReviewView'
import InventoryQualityView from '../../src/components/InventoryQualityView'
import { confirmAssetClass } from '../../src/collections/confirmAssetClass'
import { saveInventoryReview } from '../../src/collections/saveInventoryReview'
import { siteTypeID } from '../siteType'
import type { Asset, Site, User } from '../../src/payload-types'

vi.mock('@payloadcms/ui', () => ({
  Banner: ({ children }: { children: React.ReactNode }) => createElement('div', null, children),
  Button: ({ children, type }: { children: React.ReactNode; type: 'submit' }) =>
    createElement('button', { type }, children),
  Gutter: ({ children }: { children: React.ReactNode }) => createElement('div', null, children),
  Link: ({ children, href }: { children: React.ReactNode; href: string }) =>
    createElement('a', { href }, children),
  ReactSelect: ({
    inputId,
    options = [],
  }: {
    inputId?: string
    options?: { label: string; value: string }[]
  }) =>
    createElement(
      'select',
      { id: inputId, 'aria-label': 'Device accounts', multiple: true },
      options.map(({ label, value }) => createElement('option', { key: value, value }, label)),
    ),
  SelectInput: ({
    label,
    options,
    value,
  }: {
    label: string
    options: { label: string; value: string }[]
    value?: string
  }) =>
    createElement(
      'label',
      null,
      label,
      createElement(
        'select',
        { defaultValue: value },
        options.map(({ label: name, value: id }) =>
          createElement('option', { key: id, value: id }, name),
        ),
      ),
    ),
  TextInput: ({ label, value }: { label: string; value?: string }) =>
    createElement('label', null, label, createElement('input', { defaultValue: value })),
  TextareaInput: ({ label, value }: { label: string; value?: string }) =>
    createElement('label', null, label, createElement('textarea', { defaultValue: value })),
}))
vi.mock('@payloadcms/next/templates', () => ({
  DefaultTemplate: ({ children }: { children: React.ReactNode }) =>
    createElement('div', null, children),
}))

let payload: Payload
let plant: Site
let other: Site
let admin: User
let writer: User
let reader: User
let type: string
const childSites: string[] = []
const assets: string[] = []
const virtualSystems: string[] = []
const imports: string[] = []
const roles: string[] = []

const createChildSite = async (name: string, key = 'area', parent = plant.id) => {
  const result = await payload.create({
    collection: 'sites',
    data: { name, type: await siteTypeID(payload, key), parent },
  })
  childSites.push(result.id)
  return result
}

const createAsset = async (name: string, site = plant.id, levels?: Asset['purdueLevels']) => {
  const assetClass = (await payload.find({ collection: 'asset-classes', limit: 1 })).docs[0].id
  const result = await payload.create({
    collection: 'assets',
    data: {
      name,
      site,
      assetClass,
      status: 'unknown',
      purdueLevels: levels,
    },
  })
  assets.push(result.id)
  return result
}

beforeAll(async () => {
  payload = await getPayload({ config })
  type = await siteTypeID(payload, 'area')
  plant = await payload.create({
    collection: 'sites',
    data: { name: `Hierarchy ${randomUUID()}`, type: await siteTypeID(payload) },
  })
  other = await payload.create({
    collection: 'sites',
    data: { name: `Other ${randomUUID()}`, type: await siteTypeID(payload) },
  })
  const users: User[] = []
  for (const access of ['admin', 'read-write', 'read'] as const) {
    const role =
      access === 'admin'
        ? await ensureAdminRole(payload)
        : await payload.create({
            collection: 'user-roles',
            data: { name: `${access} ${randomUUID()}`, permissions: [{ site: plant.id, access }] },
          })
    if (access !== 'admin') roles.push(role.id)
    users.push(
      await payload.create({
        collection: 'users',
        data: { email: `${randomUUID()}@example.test`, password: randomUUID(), role: role.id },
      }),
    )
  }
  ;[admin, writer, reader] = users
})

afterAll(async () => {
  for (const id of imports) await payload.delete({ collection: 'asset-imports', id })
  for (const id of virtualSystems) await payload.delete({ collection: 'virtual-systems', id })
  for (const id of assets) await payload.delete({ collection: 'assets', id })
  for (const id of [...childSites].reverse()) await payload.delete({ collection: 'sites', id })
  for (const user of [writer, reader, admin])
    await payload.delete({ collection: 'users', id: user.id })
  for (const id of roles) await payload.delete({ collection: 'user-roles', id })
  for (const site of [plant, other]) await payload.delete({ collection: 'sites', id: site.id })
})

describe('site catalogue, hierarchy, and Purdue classification', () => {
  it('validates inventory review input before updating a scoped asset', async () => {
    const asset = await createAsset(`Review validation ${randomUUID()}`)
    const send = async (user: User, body: unknown, contentType = 'application/json') => {
      const req = await createLocalReq(
        {
          user,
          req: new Request('https://otserver.example/api/assets/review/inventory-review', {
            method: 'POST',
            headers: { 'Content-Type': contentType },
            body: typeof body === 'string' ? body : JSON.stringify(body),
          }) as never,
        },
        payload,
      )
      req.routeParams = { id: asset.id }
      return saveInventoryReview('assets')(req)
    }
    const base = { updatedAt: asset.updatedAt, changes: { inventoryReviewNotes: 'Verified' } }
    await expect(send(reader, base)).rejects.toThrow()
    const missingID = await createLocalReq({ user: writer }, payload)
    await expect(saveInventoryReview('assets')(missingID)).rejects.toThrow('Select an asset')
    const scanner = await createLocalReq(
      { user: writer, context: { otterScannerID: 'scanner-1' } },
      payload,
    )
    scanner.routeParams = { id: asset.id }
    await expect(saveInventoryReview('assets')(scanner)).rejects.toThrow('User authentication')
    await expect(send(writer, base, 'text/plain')).rejects.toThrow('application/json')
    await expect(send(writer, undefined)).rejects.toThrow('A JSON review is required')
    await expect(send(writer, JSON.stringify({ padding: 'x'.repeat(512 * 1024) }))).rejects.toThrow(
      'limited to 512 KiB',
    )
    await expect(send(writer, '{')).rejects.toThrow('Invalid review JSON')
    await expect(send(writer, [])).rejects.toThrow('Invalid review update')
    await expect(send(writer, { changes: base.changes })).rejects.toThrow('Invalid review fields')
    await expect(send(writer, { ...base, changes: { manualTags: [] } })).rejects.toThrow(
      'Invalid review fields',
    )
    await expect(send(writer, { ...base, changes: {}, criticality: 42 })).rejects.toThrow(
      'Invalid review fields',
    )
    await expect(send(writer, { ...base, changes: {} })).rejects.toThrow('no changes')
    await expect(send(writer, { ...base, changes: { services: [] } })).rejects.toThrow(
      'Invalid review fields',
    )
    await expect(send(writer, { ...base, criticality: 'unknown-tag' })).rejects.toThrow(
      'available criticality',
    )
    expect(
      (await payload.findByID({ collection: 'assets', id: asset.id })).inventoryReviewNotes,
    ).toBeFalsy()
  })

  it('creates an exact class rule only for an administrator confirming a new class', async () => {
    const source = await payload.find({
      collection: 'asset-classes',
      where: { legacyKey: { equals: 'other' } },
      limit: 1,
    })
    const target = await payload.create({
      collection: 'asset-classes',
      data: { name: `Review class ${randomUUID()}`, assignmentPriority: 100 },
    })
    const createdIDs: string[] = []
    const secondTarget = await payload.create({
      collection: 'asset-classes',
      data: { name: `Second review class ${randomUUID()}`, assignmentPriority: 100 },
    })
    try {
      const asset = await payload.create({
        collection: 'assets',
        data: {
          name: `Rule review ${randomUUID()}`,
          site: plant.id,
          assetClass: source.docs[0].id,
          status: 'unknown',
          vendor: 'ACME (Test)',
          model: 'Drive+1',
        },
      })
      createdIDs.push(asset.id)
      const send = async (user: User, assetID: string, updatedAt: string, targetID = target.id) => {
        const req = await createLocalReq(
          {
            user,
            req: new Request('https://otserver.example/api/assets/review/inventory-review', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                updatedAt,
                changes: { assetClass: targetID },
                createRule: true,
              }),
            }) as never,
          },
          payload,
        )
        req.routeParams = { id: assetID }
        return saveInventoryReview('assets')(req)
      }
      await expect(send(writer, asset.id, asset.updatedAt)).rejects.toThrow('Only administrators')
      await expect(send(admin, asset.id, asset.updatedAt, source.docs[0].id)).rejects.toThrow(
        'Select a new asset class',
      )
      expect(
        (await payload.findByID({ collection: 'assets', id: asset.id, depth: 0 })).assetClass,
      ).toBe(source.docs[0].id)
      await send(admin, asset.id, asset.updatedAt)
      const rule = (
        await payload.findByID({ collection: 'asset-classes', id: target.id })
      ).assignmentRules?.at(-1)
      expect(rule?.conditions?.map(({ field, regex }) => [field, regex])).toEqual([
        ['vendor', '^ACME \\(Test\\)$'],
        ['model', '^Drive\\+1$'],
      ])
      const duplicate = await payload.create({
        collection: 'assets',
        data: {
          name: `Duplicate rule ${randomUUID()}`,
          site: plant.id,
          assetClass: source.docs[0].id,
          status: 'unknown',
          vendor: 'ACME (Test)',
          model: 'Drive+1',
        },
      })
      createdIDs.push(duplicate.id)
      await send(admin, duplicate.id, duplicate.updatedAt)
      expect(
        (await payload.findByID({ collection: 'asset-classes', id: target.id })).assignmentRules,
      ).toHaveLength(1)
      await expect(send(admin, asset.id, asset.updatedAt)).rejects.toThrow('changed. Reload')

      const alreadyClassified = await payload.create({
        collection: 'assets',
        data: {
          name: `Already classified ${randomUUID()}`,
          site: plant.id,
          assetClass: target.id,
          status: 'unknown',
          vendor: 'ACME (Test)',
          model: 'Drive+1',
        },
      })
      createdIDs.push(alreadyClassified.id)
      await expect(
        send(admin, alreadyClassified.id, alreadyClassified.updatedAt, secondTarget.id),
      ).rejects.toThrow('empty or Other class')

      const missingVendor = await payload.create({
        collection: 'assets',
        data: {
          name: `Missing manufacturer ${randomUUID()}`,
          site: plant.id,
          assetClass: source.docs[0].id,
          status: 'unknown',
          model: 'Drive+1',
        },
      })
      createdIDs.push(missingVendor.id)
      await expect(
        send(admin, missingVendor.id, missingVendor.updatedAt, secondTarget.id),
      ).rejects.toThrow('manufacturer and model')
    } finally {
      for (const id of createdIDs)
        await payload.delete({ collection: 'assets', id: id }).catch(() => {})
      await payload.delete({ collection: 'asset-classes', id: target.id })
      await payload.delete({ collection: 'asset-classes', id: secondTarget.id })
    }
  })

  it('saves virtual-system services and clears criticality without touching physical bindings', async () => {
    const virtual = await payload.create({
      collection: 'virtual-systems',
      data: { name: `Virtual review ${randomUUID()}`, site: plant.id },
    })
    virtualSystems.push(virtual.id)
    const req = await createLocalReq(
      {
        user: writer,
        req: new Request('https://otserver.example/api/virtual-systems/review/inventory-review', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            updatedAt: virtual.updatedAt,
            changes: { services: [{ transport: 'tcp', port: 443, protocol: 'HTTPS' }] },
            criticality: null,
          }),
        }) as never,
      },
      payload,
    )
    req.routeParams = { id: virtual.id }
    expect((await saveInventoryReview('virtual-systems')(req)).status).toBe(200)
    const saved = await payload.findByID({
      collection: 'virtual-systems',
      id: virtual.id,
      depth: 0,
    })
    expect(saved.services?.[0]).toMatchObject({ transport: 'tcp', port: 443, protocol: 'HTTPS' })
    expect(saved.manualTags).toEqual([])
  })

  it('rejects a stale review and preserves concurrent manual tags', async () => {
    const asset = await createAsset(`Concurrent review ${randomUUID()}`)
    const group = (
      await payload.find({
        collection: 'tag-groups',
        limit: 1,
        where: { systemKey: { equals: 'criticality' } },
      })
    ).docs[0]
    const criticality = (
      await payload.find({
        collection: 'tags',
        limit: 2,
        where: { group: { equals: group.id } },
      })
    ).docs
    const unrelated = await payload.create({
      collection: 'tags',
      data: { name: `Review tag ${randomUUID()}`, color: '#64748B', manual: true },
    })
    const request = async (user: User, updatedAt: string, criticalityID: string) => {
      const req = await createLocalReq(
        {
          user,
          req: new Request('https://otserver.example/api/assets/review/inventory-review', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              updatedAt,
              changes: { inventoryReviewNotes: 'Checked in the field' },
              criticality: criticalityID,
            }),
          }) as never,
        },
        payload,
      )
      req.routeParams = { id: asset.id }
      return saveInventoryReview('assets')(req)
    }
    await expect(request(reader, asset.updatedAt, criticality[0].id)).rejects.toThrow()
    await payload.update({
      collection: 'assets',
      id: asset.id,
      data: { manualTags: [unrelated.id] },
    })
    await expect(request(writer, asset.updatedAt, criticality[0].id)).rejects.toThrow(
      'This record changed',
    )
    const fresh = await payload.findByID({ collection: 'assets', id: asset.id, depth: 0 })
    expect(await request(writer, fresh.updatedAt, criticality[1].id)).toMatchObject({ status: 200 })
    const saved = await payload.findByID({ collection: 'assets', id: asset.id, depth: 0 })
    expect(saved.manualTags).toEqual([unrelated.id, criticality[1].id])
    expect(saved.inventoryReviewNotes).toBe('Checked in the field')
    await payload.update({ collection: 'assets', id: asset.id, data: { manualTags: [] } })
    await payload.delete({ collection: 'tags', id: unrelated.id })
  })

  it('confirms a suggested class only for a writable, unchanged asset', async () => {
    const asset = await payload.create({
      collection: 'assets',
      data: { name: `Suggested class ${randomUUID()}`, site: plant.id, status: 'unknown' } as never,
    })
    assets.push(asset.id)
    const missingVersion = await createLocalReq({ user: writer }, payload)
    missingVersion.routeParams = { id: asset.id }
    await expect(confirmAssetClass(missingVersion)).rejects.toThrow('Select a current asset')
    const missingAsset = await createLocalReq({ user: writer }, payload)
    await expect(confirmAssetClass(missingAsset)).rejects.toThrow('Select a current asset')
    const confirmation = async (user: User, updatedAt: string) => {
      const req = await createLocalReq(
        {
          user,
          urlSuffix: `?updatedAt=${encodeURIComponent(updatedAt)}`,
        },
        payload,
      )
      req.routeParams = { id: asset.id }
      return confirmAssetClass(req)
    }
    expect(
      (asset.fieldProvenance as { assetClass?: { source?: string } })?.assetClass?.source,
    ).toBe('default')
    await expect(confirmation(reader, asset.updatedAt)).rejects.toThrow()
    const result = await confirmation(writer, asset.updatedAt)
    expect(result.status).toBe(200)
    const confirmed = await payload.findByID({ collection: 'assets', id: asset.id, depth: 0 })
    expect(
      (confirmed.fieldProvenance as { assetClass?: { source?: string } })?.assetClass?.source,
    ).toBe('human')
    await expect(confirmation(writer, asset.updatedAt)).rejects.toThrow('This asset changed')
    const reviewed = await payload.update({
      collection: 'assets',
      id: asset.id,
      data: {
        inventoryReviewedAt: '2026-11-29',
        inventoryReviewedBy: 'Site engineer',
        inventoryReviewNotes: 'Walkdown register',
        inventoryReviewDue: '2027-11-29',
      },
      overrideAccess: false,
      req: await createLocalReq({ user: writer }, payload),
    })
    expect(reviewed.inventoryReviewedAt?.slice(0, 10)).toBe('2026-11-29')
    expect(reviewed.inventoryReviewDue?.slice(0, 10)).toBe('2027-11-29')
    const auditWhere: Where = {
      and: [{ targetCollection: { equals: 'assets' } }, { documentID: { equals: asset.id } }],
    }
    const previousAudits = await payload.count({ collection: 'audit-logs', where: auditWhere })
    const reviewReq = await createLocalReq(
      {
        user: writer,
        req: new Request('https://otserver.example/api/assets/review/inventory-review', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            updatedAt: reviewed.updatedAt,
            changes: {
              inventoryReviewedAt: '2026-11-29',
              inventoryReviewedBy: 'Site engineer',
              inventoryReviewNotes: 'Walkdown register',
              inventoryReviewDue: '2027-11-29',
            },
          }),
        }) as never,
      },
      payload,
    )
    reviewReq.routeParams = { id: asset.id }
    expect((await saveInventoryReview('assets')(reviewReq)).status).toBe(200)
    expect((await payload.count({ collection: 'audit-logs', where: auditWhere })).totalDocs).toBe(
      previousAudits.totalDocs + 1,
    )
  })

  it('guides an accessible site review without showing other sites or descendants', async () => {
    const site = await createChildSite(`Review ${randomUUID()}`)
    const emptySite = await createChildSite(`Empty review ${randomUUID()}`)
    const child = await createChildSite(`Review child ${randomUUID()}`, 'area', site.id)
    const first = await createAsset('Review instrument A', site.id)
    await payload.update({
      collection: 'assets',
      id: first.id,
      overrideAccess: false,
      user: admin,
      data: {
        deviceAccounts: 'Controller service\nOperator, Service reader',
        protocols: ['profinet'],
        supportedProtocols: 'profinet\nSite-specific protocol',
      },
    })
    const second = await createAsset('Review instrument B', site.id)
    for (let index = 0; index < 6; index++)
      await createAsset(`Review instrument ${index + 3}`, site.id)
    const virtual = await payload.create({
      collection: 'virtual-systems',
      data: { name: 'Review virtual system', site: site.id },
    })
    virtualSystems.push(virtual.id)
    await createAsset('Review child instrument', child.id)
    await createAsset('Review private instrument', other.id)
    const props = {
      payload,
      initPageResult: {
        req: await createLocalReq({ user: reader }, payload),
        visibleEntities: { collections: [], globals: [] },
      },
      searchParams: { site: site.id },
    }
    const html = renderToStaticMarkup(await LifecycleReviewView(props as never))
    expect(html).toContain('1 of 9')
    expect(html).toContain('Review instrument A')
    expect(html).not.toContain('Review child instrument')
    expect(html).not.toContain('Review private instrument')
    expect(html).toContain('Communication protocols')
    expect(html).toContain(`/collections/assets/${first.id}/edit`)
    expect(html).toContain('Skip to next asset')
    expect(html).toContain('Inventory checklist')
    expect(html).toContain('Recorded values still need human verification')
    expect(html).not.toContain('Save review and next')
    const next = renderToStaticMarkup(
      await LifecycleReviewView({ ...props, searchParams: { site: site.id, step: '2' } } as never),
    )
    expect(next).toContain('Review instrument B')
    expect(next).toContain(`/collections/assets/${second.id}/edit`)
    const writable = renderToStaticMarkup(
      await LifecycleReviewView({
        ...props,
        initPageResult: {
          ...props.initPageResult,
          req: await createLocalReq({ user: writer }, payload),
        },
      } as never),
    )
    expect(writable).toContain('Save changes')
    expect(writable).toContain('Save review and next')
    const protocolOptions =
      writable.match(/<select id="review-supportedProtocols"[^>]*>([\s\S]*?)<\/select>/)?.[1] || ''
    expect(protocolOptions.match(/value="profinet"/g)).toHaveLength(1)
    expect(protocolOptions).toContain('Site-specific protocol')
    const accountOptions =
      writable.match(/<select id="review-deviceAccounts"[^>]*>([\s\S]*?)<\/select>/)?.[1] || ''
    expect(accountOptions).toContain('Controller service')
    expect(accountOptions).toContain('Operator')
    expect(accountOptions).toContain('Service reader')
    const last = renderToStaticMarkup(
      await LifecycleReviewView({ ...props, searchParams: { site: site.id, step: '9' } } as never),
    )
    expect(last).toContain('Review virtual system')
    expect(last).toContain(`/collections/virtual-systems/${virtual.id}`)
    expect(last).toContain('Check remaining inventory gaps')
    expect(last).toContain(`/inventory-quality?site=${site.id}`)
    const gaps = renderToStaticMarkup(await InventoryQualityView(props as never))
    expect(gaps).toContain('Review instrument A')
    expect(gaps).not.toContain('Review private instrument')
    const nextGaps = renderToStaticMarkup(
      await InventoryQualityView({
        ...props,
        searchParams: { site: [site.id], page: ['2'] },
      } as never),
    )
    expect(nextGaps).toContain('No assets on this page need review')
    expect(nextGaps).toContain('Previous page')
    const allGaps = renderToStaticMarkup(
      await InventoryQualityView({ ...props, searchParams: {} } as never),
    )
    expect(allGaps).toContain('All accessible sites')
    expect(allGaps).not.toContain('Review private instrument')
    const unavailableGaps = renderToStaticMarkup(
      await InventoryQualityView({
        ...props,
        searchParams: { site: other.id, page: 'invalid' },
      } as never),
    )
    expect(unavailableGaps).toContain('This site is not available to you')
    expect(unavailableGaps).not.toContain('Review private instrument')
    const noSite = renderToStaticMarkup(
      await LifecycleReviewView({ ...props, searchParams: {} } as never),
    )
    expect(noSite).toContain('Select a site to see its active')
    const empty = renderToStaticMarkup(
      await LifecycleReviewView({ ...props, searchParams: { site: emptySite.id } } as never),
    )
    expect(empty).toContain('No active assets or virtual systems')
    const stale = renderToStaticMarkup(
      await LifecycleReviewView({
        ...props,
        searchParams: { site: site.id, step: '100' },
      } as never),
    )
    expect(stale).toContain('That review step is no longer available')
    const repeated = renderToStaticMarkup(
      await LifecycleReviewView({
        ...props,
        searchParams: { site: [site.id, other.id], step: ['1', '2'] },
      } as never),
    )
    expect(repeated).toContain('Review instrument A')
    const denied = renderToStaticMarkup(
      await LifecycleReviewView({ ...props, searchParams: { site: other.id } } as never),
    )
    expect(denied).toContain('This site is not available')
    expect(denied).not.toContain('Review private instrument')
  })

  it('seeds once, preserves edited defaults, and restricts catalogue administration', async () => {
    const before = await payload.count({ collection: 'site-types' })
    expect(before.totalDocs).toBeGreaterThanOrEqual(defaultSiteTypes.length)
    const blockedDefaults = await payload.find({
      collection: 'site-types',
      where: { blockImports: { equals: true } },
      pagination: false,
    })
    expect(blockedDefaults.docs.map(({ key }) => key).sort()).toEqual([
      'city',
      'continent',
      'country',
      'enterprise',
      'site',
    ])
    const mappedDefaults = await payload.find({
      collection: 'site-types',
      where: {
        key: {
          in: [
            'to-be-changed',
            'continent',
            'country',
            'region',
            'city',
            'site',
            'area',
            'production-line',
          ],
        },
      },
      pagination: false,
    })
    expect(
      Object.fromEntries(mappedDefaults.docs.map(({ key, isa95Element }) => [key, isa95Element])),
    ).toEqual({
      area: 'area',
      city: 'area',
      continent: 'enterprise',
      country: 'area',
      'production-line': 'production-line',
      region: 'area',
      site: 'site',
      'to-be-changed': 'site',
    })
    expect(defaultSiteTypes.every(({ isa95Element }) => isa95Element)).toBe(true)
    expect(new Set(isa95Elements.map(({ value }) => value)).size).toBe(isa95Elements.length)
    const countryID = await siteTypeID(payload, 'country')
    const country = await payload.findByID({ collection: 'site-types', id: countryID })
    try {
      await payload.update({
        collection: 'site-types',
        id: countryID,
        data: { name: 'Country (customized)', active: false, blockImports: false },
        overrideAccess: false,
        user: admin,
      })
      await initializeSiteTypes(payload)
      expect((await payload.count({ collection: 'site-types' })).totalDocs).toBe(before.totalDocs)
      expect(await payload.findByID({ collection: 'site-types', id: countryID })).toMatchObject({
        name: 'Country (customized)',
        active: false,
        blockImports: false,
      })
      await expect(payload.delete({ collection: 'site-types', id: countryID })).rejects.toThrow(
        'Retire built-in',
      )
      await expect(
        payload.create({ collection: 'sites', data: { name: 'Retired type', type: countryID } }),
      ).rejects.toThrow()
    } finally {
      await payload.update({
        collection: 'site-types',
        id: countryID,
        data: { name: country.name, active: true, blockImports: country.blockImports },
      })
    }
    expect(
      (await payload.find({ collection: 'site-types', overrideAccess: false, user: reader }))
        .totalDocs,
    ).toBe(before.totalDocs)
    for (const user of [writer, reader]) {
      await expect(
        payload.create({
          collection: 'site-types',
          overrideAccess: false,
          user,
          data: { name: 'Forbidden', key: randomUUID(), active: true, category: 'custom' },
        }),
      ).rejects.toMatchObject({ status: 403 })
      await expect(
        payload.update({
          collection: 'site-types',
          id: type,
          data: { active: false },
          overrideAccess: false,
          user,
        }),
      ).rejects.toMatchObject({ status: 403 })
      await expect(
        payload.delete({ collection: 'site-types', id: type, overrideAccess: false, user }),
      ).rejects.toMatchObject({ status: 403 })
    }
    await expect(
      payload.find({ collection: 'site-types', overrideAccess: false }),
    ).rejects.toMatchObject({ status: 403 })
    const scannerReq = await createLocalReq({ context: { otterScannerSiteID: plant.id } }, payload)
    await expect(
      payload.find({ collection: 'site-types', req: scannerReq, overrideAccess: false }),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      payload.create({
        collection: 'sites',
        data: { name: 'Scanner-created area', type, parent: plant.id },
        req: scannerReq,
        overrideAccess: false,
      }),
    ).rejects.toMatchObject({ status: 403 })
  })

  it('protects referenced and retired types, rejects free text, and audits catalogue edits', async () => {
    const custom = await payload.create({
      collection: 'site-types',
      overrideAccess: false,
      user: admin,
      data: {
        name: `  Test   station ${randomUUID()}  `,
        key: randomUUID(),
        active: true,
        category: 'custom',
      },
    })
    const site = await payload.create({
      collection: 'sites',
      data: { name: 'Custom scope', type: custom.id },
      overrideAccess: false,
      user: admin,
    })
    try {
      expect(custom.name).toBe(custom.name.trim())
      await expect(
        payload.create({
          collection: 'site-types',
          data: {
            name: custom.name.toUpperCase(),
            key: randomUUID(),
            active: true,
            category: 'custom',
          },
        }),
      ).rejects.toThrow()
      await expect(payload.delete({ collection: 'site-types', id: custom.id })).rejects.toThrow(
        'Reassign',
      )
      await payload.update({
        collection: 'site-types',
        id: custom.id,
        data: { active: false, key: 'changed' },
        overrideAccess: false,
        user: admin,
      })
      expect((await payload.findByID({ collection: 'site-types', id: custom.id })).key).toBe(
        custom.key,
      )
      await payload.update({
        collection: 'sites',
        id: site.id,
        data: { description: 'Retired references still editable' },
        overrideAccess: false,
        user: admin,
      })
      await expect(
        payload.update({ collection: 'sites', id: plant.id, data: { type: custom.id } }),
      ).rejects.toThrow()
      await expect(
        payload.create({ collection: 'sites', data: { name: 'Invalid', type: 'Plant' } }),
      ).rejects.toThrow()
      const field = siteTypeField
      if (field.type !== 'relationship' || typeof field.filterOptions !== 'function')
        throw new Error('Expected relationship')
      const filter = await field.filterOptions({
        id: site.id,
        req: await createLocalReq({ user: admin }, payload),
      } as never)
      expect(filter).toEqual({ or: [{ active: { equals: true } }, { id: { equals: custom.id } }] })
      const audit = await payload.find({
        collection: 'audit-logs',
        where: {
          and: [
            { targetCollection: { equals: 'site-types' } },
            { documentID: { equals: custom.id } },
            { action: { equals: 'update' } },
          ],
        },
      })
      expect(audit.docs[0].actorID).toBe(admin.id)
    } finally {
      await payload.delete({ collection: 'sites', id: site.id })
      await payload.delete({ collection: 'site-types', id: custom.id })
    }
  })

  it('uses ordinary sites for production areas and cells with inherited permissions and exact scan scopes', async () => {
    const area = await createChildSite('Packaging')
    const line = await createChildSite('Line 2', 'production-line', area.id)
    const cell = await createChildSite('Filler', 'work-cell', line.id)
    const remote = await createChildSite('Other plant cell', 'work-cell', other.id)
    expect(cell.path).toBe(`${plant.path} / Packaging / Line 2 / Filler`)
    await payload.update({
      collection: 'sites',
      id: area.id,
      data: { name: 'Packing' },
      overrideAccess: false,
      user: writer,
    })
    expect((await payload.findByID({ collection: 'sites', id: cell.id })).path).toBe(
      `${plant.path} / Packing / Line 2 / Filler`,
    )
    await expect(
      payload.update({
        collection: 'sites',
        id: area.id,
        data: { parent: cell.id },
      }),
    ).rejects.toThrow()
    await expect(
      payload.update({
        collection: 'sites',
        id: line.id,
        data: { parent: remote.id },
        overrideAccess: false,
        user: writer,
      }),
    ).rejects.toThrow()
    await expect(payload.delete({ collection: 'sites', id: line.id })).rejects.toThrow(
      'Move or delete',
    )
    await expect(payload.delete({ collection: 'sites', id: plant.id })).rejects.toThrow(
      'child sites',
    )
    const visible = await payload.find({
      collection: 'sites',
      overrideAccess: false,
      user: reader,
    })
    expect(visible.docs.map(({ id }) => id)).toContain(cell.id)
    expect(visible.docs.map(({ id }) => id)).not.toContain(remote.id)
    await expect(
      payload.update({
        collection: 'sites',
        id: cell.id,
        data: { name: 'Forbidden' },
        overrideAccess: false,
        user: reader,
      }),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      payload.create({
        collection: 'sites',
        data: { name: 'Forbidden', parent: other.id, type },
        overrideAccess: false,
        user: writer,
      }),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      payload.delete({
        collection: 'sites',
        id: remote.id,
        overrideAccess: false,
        user: writer,
      }),
    ).rejects.toThrow()
    const asset = await createAsset('Filler PLC', line.id, ['1', '2'])
    await expect(
      payload.update({
        collection: 'assets',
        id: asset.id,
        data: { site: remote.id },
        overrideAccess: false,
        user: writer,
      }),
    ).rejects.toThrow()
    await performIdentityAction(
      asset.id,
      { action: 'transfer', site: cell.id, reason: 'Reassign within the site hierarchy' },
      await createLocalReq({ user: writer }, payload),
    )
    const changed = await payload.findByID({ collection: 'assets', id: asset.id, depth: 0 })
    expect(changed).toMatchObject({
      site: cell.id,
      uuid: asset.uuid,
      purdueLevels: ['1', '2'],
    })
    expect(changed.fieldProvenance).toMatchObject({
      purdueLevels: { quality: 'human' },
    })
    await payload.update({
      collection: 'assets',
      id: asset.id,
      data: { deletedAt: new Date().toISOString() },
      trash: true,
    })
    await expect(payload.delete({ collection: 'sites', id: cell.id })).rejects.toThrow('Trash')
    await payload.update({
      collection: 'assets',
      id: asset.id,
      data: { deletedAt: null },
      trash: true,
    })
    await performIdentityAction(
      asset.id,
      { action: 'transfer', site: other.id, reason: 'Move test hardware' },
      await createLocalReq({ user: admin }, payload),
    )
    expect(await payload.findByID({ collection: 'assets', id: asset.id, depth: 0 })).toMatchObject({
      site: other.id,
      uuid: asset.uuid,
    })
    const filter = await filterSiteParents({
      id: area.id,
      req: await createLocalReq({ user: writer }, payload),
    })
    expect(filter).toMatchObject({
      and: [
        { id: { not_in: expect.arrayContaining([area.id, line.id, cell.id]) } },
        { id: { in: expect.arrayContaining([plant.id, area.id, line.id, cell.id]) } },
      ],
    })
    const scannerSites = await payload.find({
      collection: 'sites',
      overrideAccess: false,
      req: await createLocalReq({ context: { otterScannerSiteID: plant.id } }, payload),
    })
    expect(scannerSites.docs.map(({ id }) => id)).toEqual([plant.id])
  })

  it('preserves Purdue classification across Otter imports into a production site', async () => {
    const importSite = await createChildSite('Import cell', 'work-cell')
    const readFile = (await import('node:fs/promises')).readFile
    const sample = JSON.parse(
      await readFile('tests/otserver_otter_files/OTserver-Otter-known-vulnerability.json', 'utf8'),
    )
    const upload = async () => {
      const data = Buffer.from(JSON.stringify(sample))
      const result = await payload.create({
        collection: 'asset-imports',
        data: {
          source: 'otserver-otter',
          sourceVersion: 'demo',
          status: 'pending',
          site: importSite.id,
        },
        file: {
          name: `${randomUUID()}.json`,
          data,
          mimetype: 'application/json',
          size: data.length,
        },
        overrideAccess: false,
        user: writer,
      })
      imports.push(result.id)
      return result
    }
    const first = await upload()
    expect(first.status).toBe('completed')
    const found = await payload.find({
      collection: 'assets',
      depth: 0,
      where: {
        and: [{ site: { equals: importSite.id } }, { importSource: { equals: 'otserver-otter' } }],
      },
    })
    expect(found.docs.length).toBeGreaterThan(0)
    assets.push(...found.docs.map(({ id }) => id))
    const device = found.docs[0]
    await payload.update({
      collection: 'assets',
      id: device.id,
      data: { purdueLevels: ['0', '1'] },
      overrideAccess: false,
      user: writer,
    })
    await payload.delete({ collection: 'asset-imports', id: first.id })
    imports.splice(imports.indexOf(first.id), 1)
    const repeated = await upload()
    expect(repeated.status).toBe('completed')
    expect(await payload.findByID({ collection: 'assets', id: device.id, depth: 0 })).toMatchObject(
      {
        uuid: device.uuid,
        site: importSite.id,
        purdueLevels: ['0', '1'],
        fieldProvenance: {
          purdueLevels: { quality: 'human' },
        },
      },
    )
    expect(
      (
        await payload.find({
          collection: 'assets',
          where: {
            and: [
              { site: { equals: importSite.id } },
              { importSource: { equals: 'otserver-otter' } },
            ],
          },
        })
      ).totalDocs,
    ).toBe(found.totalDocs)
  })

  it('serializes catalogue deletion with new site references', async () => {
    const custom = await payload.create({
      collection: 'site-types',
      data: {
        name: `Concurrent type ${randomUUID()}`,
        key: randomUUID(),
        category: 'custom',
        active: true,
      },
    })
    const typeRace = await Promise.allSettled([
      payload.create({
        collection: 'sites',
        data: { name: 'Racing site', parent: plant.id, type: custom.id },
      }),
      payload.delete({ collection: 'site-types', id: custom.id }),
    ])
    expect(typeRace.filter(({ status }) => status === 'fulfilled')).toHaveLength(1)
    if (typeRace[0].status === 'fulfilled') {
      const site = typeRace[0].value as { id: string }
      childSites.push(site.id)
      expect(await payload.findByID({ collection: 'site-types', id: custom.id })).toBeTruthy()
      await payload.update({ collection: 'sites', id: site.id, data: { type } })
      await payload.delete({ collection: 'site-types', id: custom.id })
    }
  })

  it('filters classifications consistently and renders scoped counts including unclassified assets', async () => {
    const classified = await createAsset('Multi-function asset', plant.id, ['0', '3'])
    const unclassified = await createAsset('Unclassified asset', undefined, [])
    expect(purdueLabel(['0'])).toContain('Level 0')
    expect(purdueLabel([])).toBe('Unclassified')
    await expect(
      payload.update({
        collection: 'assets',
        id: classified.id,
        data: { purdueLevels: ['3.5'] as never },
      }),
    ).rejects.toThrow()
    const filters: Where[] = [{ purdueLevels: { equals: '0' } }, { site: { equals: plant.id } }]
    for (const where of filters) {
      const direct = await payload.find({
        collection: 'assets',
        where,
        overrideAccess: false,
        user: reader,
      })
      const searched = await payload.find({
        collection: 'assets',
        where: parseAssetSearch(whereToLucene(where)),
        overrideAccess: false,
        user: reader,
      })
      expect(searched.docs.map(({ id }) => id).sort()).toEqual(
        direct.docs.map(({ id }) => id).sort(),
      )
      expect(direct.docs.map(({ id }) => id)).toContain(classified.id)
    }
    const props = {
      payload,
      initPageResult: {
        req: await createLocalReq({ user: reader }, payload),
        visibleEntities: { collections: [], globals: [] },
      },
      searchParams: { site: plant.id },
    }
    const html = renderToStaticMarkup(await PurdueView(props as never))
    expect(html).toContain('Level 0')
    expect(html).toContain('Unclassified')
    expect(html).not.toContain(other.name)
    const links = [...html.matchAll(/href="([^"]*search=[^"]*)"/g)].map((match) =>
      match[1].replaceAll('&amp;', '&'),
    )
    expect(links).toHaveLength(7)
    const unclassifiedQuery = new URL(links.at(-1)!, 'http://localhost').searchParams.get('search')!
    const result = await payload.find({
      collection: 'assets',
      where: parseAssetSearch(unclassifiedQuery),
      overrideAccess: false,
      user: reader,
    })
    expect(result.docs.map(({ id }) => id)).toContain(unclassified.id)
    expect(result.docs.map(({ id }) => id)).not.toContain(classified.id)
    const inaccessible = renderToStaticMarkup(
      await PurdueView({ ...props, searchParams: { site: other.id } } as never),
    )
    expect(inaccessible).toContain('Select an accessible site')
    expect(inaccessible).not.toContain(other.name)
  })

  it('renders site fallbacks without paths and an empty accessible hierarchy', async () => {
    const find = vi.fn().mockResolvedValue({
      docs: [{ id: 'site-1', name: 'Plant One' }],
    })
    const props = {
      payload: {
        config: { routes: { admin: '/admin' } },
        count: vi.fn().mockResolvedValue({ totalDocs: 0 }),
        find,
      },
      initPageResult: {
        req: { user: null },
        visibleEntities: { collections: [], globals: [] },
      },
      searchParams: { site: 'site-1' },
    }
    const html = renderToStaticMarkup(await PurdueView(props as never))
    expect(html).toContain('Plant One')
    expect(html).toContain('0 unique assets')
    find.mockResolvedValueOnce({ docs: [] })
    const empty = renderToStaticMarkup(await PurdueView({ ...props, searchParams: {} } as never))
    expect(empty).toContain('No accessible sites yet')
  })

  it('rejects invalid site type locks', async () => {
    const req = {
      transactionID: 'site-type-lock',
      payload: {
        db: {
          connection: payload.db.connection,
          sessions: { 'site-type-lock': {} },
        },
        findByID: vi.fn().mockResolvedValue({ active: true }),
      },
    }
    await expect(
      enforceSiteType({ data: { type: 'not-an-object-id' }, req } as never),
    ).rejects.toThrow('Select an existing site type.')
  })

  it('rename cascades descendant paths and audits each real path change', async () => {
    const typeId = await siteTypeID(payload)
    const parent = await payload.create({
      collection: 'sites',
      data: { name: `P ${randomUUID()}`, type: typeId },
    })
    const child = await payload.create({
      collection: 'sites',
      data: { name: 'C', type: typeId, parent: parent.id },
    })
    const grandchild = await payload.create({
      collection: 'sites',
      data: { name: 'G', type: typeId, parent: child.id },
    })
    try {
      await payload.update({ collection: 'sites', id: parent.id, data: { name: 'P2' } })
      const updatedChild = await payload.findByID({ collection: 'sites', id: child.id, depth: 0 })
      const updatedGrandchild = await payload.findByID({
        collection: 'sites',
        id: grandchild.id,
        depth: 0,
      })
      expect(updatedChild.path).toBe(`P2 / C`)
      expect(updatedGrandchild.path).toBe(`P2 / C / G`)
      const audits = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        limit: 10,
        overrideAccess: true,
        pagination: false,
        where: {
          and: [{ documentID: { equals: grandchild.id } }, { action: { equals: 'update' } }],
        },
      })
      expect(audits.docs).toHaveLength(1)
      const changes = audits.docs[0].changes as Record<string, { after?: unknown }> | undefined
      expect(changes?.path?.after).toBe(`P2 / C / G`)
    } finally {
      await payload.delete({ collection: 'sites', id: grandchild.id, overrideAccess: true })
      await payload.delete({ collection: 'sites', id: child.id, overrideAccess: true })
      await payload.delete({ collection: 'sites', id: parent.id, overrideAccess: true })
    }
  })
})
