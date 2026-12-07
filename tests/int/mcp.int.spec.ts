import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { createLocalReq, getPayload, handleEndpoints, type Payload } from 'payload'

import config from '@/payload.config'
import { GET as getApiDocs } from '@/app/(payload)/api-docs/openapi.json/route'
import { ensureAdminRole } from '@/collections/UserRoles'
import { siteTypeID } from '../siteType'

describe('MCP inventory access', () => {
  let payload: Payload
  let adminID: string
  let readerID: string
  let roleID: string
  let keyID: string
  let originalEnabled: boolean | null | undefined
  const sites: string[] = []
  const assets: string[] = []
  const tags: string[] = []
  const extraVulnerabilities: string[] = []
  let vulnerabilityID: string
  const cve = 'CVE-2099-08123'
  const key = randomUUID()
  const adminKey = randomUUID()
  const readerKey = randomUUID()
  const visibleName = `MCP visible ${randomUUID()}`
  const hiddenName = `MCP hidden ${randomUUID()}`

  const callMcp = async (authorization?: string, method = 'tools/list', params?: unknown) => {
    const request = new Request('http://localhost/api/mcp', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...(authorization ? { Authorization: authorization } : {}),
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, ...(params ? { params } : {}) }),
    })
    const req = await createLocalReq(
      {
        req: {
          body: request.body,
          headers: request.headers,
          method: request.method,
          url: request.url,
        } as never,
      },
      payload,
    )
    const endpoint = payload.config.endpoints?.find(
      ({ method, path }) => method === 'post' && path === '/mcp',
    )
    if (!endpoint) throw new Error('MCP endpoint is missing.')
    return endpoint.handler(req)
  }

  const expectKeyRejectedOutsideMcp = async () => {
    const authorization = `payload-mcp-api-keys API-Key ${key}`
    const rest = await handleEndpoints({
      config: payload.config,
      path: '/api/asset-fields',
      request: new Request('http://localhost/api/asset-fields', {
        headers: { Authorization: authorization },
      }),
    })
    expect(rest.status).toBe(403)
    const docs = await getApiDocs(
      new Request('http://localhost/api-docs/openapi.json', {
        headers: { Authorization: authorization },
      }),
    )
    expect(docs.status).toBe(401)
  }

  beforeAll(async () => {
    payload = await getPayload({ config })
    expect(
      payload.config.collections.find(({ slug }) => slug === 'payload-mcp-api-keys')?.labels.plural,
    ).toBe('MCP keys')
    const keyCollection = payload.config.collections.find(
      ({ slug }) => slug === 'payload-mcp-api-keys',
    )
    expect(keyCollection?.admin?.description).toContain('generate its API key on the saved record')
    const apiKeyField = keyCollection?.fields.find(
      (field) => 'name' in field && field.name === 'apiKey',
    )
    if (apiKeyField?.type !== 'text') throw new Error('MCP API key field is missing.')
    expect(await apiKeyField.access?.create?.({} as never)).toBe(false)
    expect(
      JSON.stringify(
        keyCollection?.fields.find((field) => 'name' in field && field.name === 'label'),
      ),
    ).toContain('Authorization: Bearer <key>')
    originalEnabled = (await payload.findGlobal({ slug: 'application-settings' })).mcpEnabled
    const type = await siteTypeID(payload)
    for (const name of ['Allowed', 'Other']) {
      const site = await payload.create({
        collection: 'sites',
        data: { name: `MCP ${name} ${randomUUID()}`, type },
      })
      sites.push(site.id)
    }
    const role = await payload.create({
      collection: 'user-roles',
      data: {
        name: `MCP reader ${randomUUID()}`,
        permissions: [{ site: sites[0], access: 'read' }],
      },
    })
    roleID = role.id
    const adminRole = await ensureAdminRole(payload)
    const admin = await payload.create({
      collection: 'users',
      data: {
        apiKey: adminKey,
        email: `mcp-admin-${randomUUID()}@example.test`,
        enableAPIKey: true,
        password: randomUUID(),
        role: adminRole.id,
      },
    })
    adminID = admin.id
    const reader = await payload.create({
      collection: 'users',
      data: {
        apiKey: readerKey,
        email: `mcp-reader-${randomUUID()}@example.test`,
        enableAPIKey: true,
        password: randomUUID(),
        role: roleID,
      },
    })
    readerID = reader.id
    const assetClass = (await payload.find({ collection: 'asset-classes', limit: 1 })).docs[0].id
    for (const [name, site] of [
      [visibleName, sites[0]],
      [hiddenName, sites[1]],
    ] as const) {
      const asset = await payload.create({
        collection: 'assets',
        data: {
          name,
          site,
          assetClass,
          status: 'unknown',
          vendor: 'Siemens',
          model: 'SIMATIC S7-1500',
          firmwareVersion: '2.5',
        },
      })
      assets.push(asset.id)
    }
    vulnerabilityID = (
      await payload.create({
        collection: 'vulnerabilities',
        data: {
          cve,
          cvssScore: 4,
          cvssSeverity: 'MEDIUM',
          products: ['simatics71500firmware'],
          productTokens: ['simatic', 's7', '1500'],
          affected: [
            {
              part: 'a',
              vendor: 'siemens',
              product: 'simatic_s7-1500_firmware',
              version: '*',
              versionStartIncluding: '2.0',
              versionEndExcluding: '3.0',
            },
          ],
        },
      })
    ).id
    for (const id of assets) {
      await payload.update({
        collection: 'assets',
        id,
        data: { vulnerabilityCount: 1 },
        context: { vulnerabilityCountSync: true },
      })
    }
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { mcpEnabled: false },
      overrideAccess: false,
      user: admin,
    })
  })

  afterAll(async () => {
    if (!payload) return
    if (adminID) {
      await payload.updateGlobal({
        slug: 'application-settings',
        data: { mcpEnabled: originalEnabled === true },
      })
    }
    if (keyID) await payload.delete({ collection: 'payload-mcp-api-keys', id: keyID })
    if (vulnerabilityID)
      await payload.delete({ collection: 'vulnerabilities', id: vulnerabilityID })
    for (const id of extraVulnerabilities)
      await payload.delete({ collection: 'vulnerabilities', id })
    const reviews = await payload.find({
      collection: 'asset-vulnerability-reviews',
      where: { asset: { in: assets } },
      pagination: false,
    })
    for (const review of reviews.docs)
      await payload.delete({ collection: 'asset-vulnerability-reviews', id: review.id })
    for (const id of assets) await payload.delete({ collection: 'assets', id, trash: true })
    for (const id of tags) await payload.delete({ collection: 'tags', id })
    if (readerID) await payload.delete({ collection: 'users', id: readerID })
    if (adminID) await payload.delete({ collection: 'users', id: adminID })
    if (roleID) await payload.delete({ collection: 'user-roles', id: roleID })
    for (const id of sites) await payload.delete({ collection: 'sites', id })
  })

  it('defaults off and reserves key issuance for administrators', async () => {
    const reader = await payload.findByID({ collection: 'users', id: readerID })
    const admin = await payload.findByID({ collection: 'users', id: adminID })
    await expect(callMcp()).rejects.toMatchObject({ status: 401 })
    await expect(
      payload.updateGlobal({
        slug: 'application-settings',
        data: { mcpEnabled: true },
        overrideAccess: false,
        user: reader,
      }),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      payload.create({
        collection: 'payload-mcp-api-keys',
        data: { user: readerID, apiKey: randomUUID(), label: 'Denied' },
        overrideAccess: false,
        user: reader,
      }),
    ).rejects.toMatchObject({ status: 403 })
    const created = await payload.create({
      collection: 'payload-mcp-api-keys',
      data: {
        user: readerID,
        apiKey: key,
        label: 'Site reader',
      },
      overrideAccess: false,
      user: admin,
    })
    keyID = created.id
    expect(created.user).toMatchObject({ id: readerID })
    expect(created.enableAPIKey).toBe(true)
    expect(created.assets).toMatchObject({ find: true })
    expect(created.sites).toMatchObject({ find: true })
    expect(created['payload-mcp-tool']).toMatchObject({ getAssetVulnerabilities: true })
    expect(created['payload-mcp-tool']).toMatchObject({
      updateFindingStatus: false,
      bulkUpdateFindings: false,
      updateAsset: false,
      deleteAsset: false,
      updateChange: false,
    })
    expect(created.hasAPIKey).not.toBe(true)
    await expect(
      payload.find({ collection: 'payload-mcp-api-keys', overrideAccess: false, user: reader }),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      payload.find({ collection: 'users', overrideAccess: false, user: created }),
    ).rejects.toMatchObject({ status: 403 })
    const audit = await payload.find({
      collection: 'audit-logs',
      limit: 1,
      where: { targetCollection: { equals: 'payload-mcp-api-keys' } },
    })
    expect(audit.docs[0]).toMatchObject({ action: 'create', actorEmail: admin.email })
    expect(JSON.stringify(audit.docs[0])).not.toContain(key)
    await expect(callMcp(`Bearer ${key}`)).rejects.toMatchObject({ status: 401 })
    await expectKeyRejectedOutsideMcp()
  })

  it('enables read-only tools without expanding the key owner’s site scope', async () => {
    const admin = await payload.findByID({ collection: 'users', id: adminID })
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { mcpEnabled: true },
      overrideAccess: false,
      user: admin,
    })
    await expect(callMcp()).rejects.toMatchObject({ status: 401 })
    await expect(callMcp('Bearer not-a-key')).rejects.toMatchObject({ status: 401 })
    await expect(callMcp(`Bearer ${key}`)).rejects.toMatchObject({ status: 401 })
    await payload.update({
      collection: 'payload-mcp-api-keys',
      id: keyID,
      data: { apiKey: key, enableAPIKey: true },
      overrideAccess: false,
      user: admin,
    })

    const listed = await callMcp(`Bearer ${key}`)
    expect(listed.status).toBe(200)
    await expectKeyRejectedOutsideMcp()
    const listing = await listed.text()
    expect(listing).toContain('findAssets')
    expect(listing).toContain('findSites')
    expect(listing).toContain('getAssetVulnerabilities')
    expect(listing).not.toContain('createAssets')
    expect(listing).not.toContain('findUsers')

    const found = await callMcp(`Bearer ${key}`, 'tools/call', {
      name: 'findAssets',
      arguments: { where: JSON.stringify({ name: { contains: 'MCP ' } }) },
    })
    expect(found.status).toBe(200)
    const result = await found.text()
    expect(result).toContain(visibleName)
    expect(result).not.toContain(hiddenName)

    const accessible = await callMcp(`Bearer ${key}`, 'tools/call', {
      name: 'getAssetVulnerabilities',
      arguments: { assetID: assets[0] },
    })
    expect(accessible.status).toBe(200)
    expect(await accessible.text()).toContain(cve)
    const inaccessible = await callMcp(`Bearer ${key}`, 'tools/call', {
      name: 'getAssetVulnerabilities',
      arguments: { assetID: assets[1] },
    })
    expect(await inaccessible.text()).not.toContain(cve)

    await payload.updateGlobal({
      slug: 'application-settings',
      data: { mcpEnabled: false },
      overrideAccess: false,
      user: admin,
    })
    await expect(callMcp(`Bearer ${key}`)).rejects.toMatchObject({ status: 401 })
  })

  it('requires explicit write-tool grants and enforces site scope, revisions, rationale, and soft deletion', async () => {
    const admin = await payload.findByID({ collection: 'users', id: adminID })
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { mcpEnabled: true },
      overrideAccess: false,
      user: admin,
    })
    const invoke = async (name: string, args: Record<string, unknown> = {}) => {
      const response = await callMcp(`Bearer ${key}`, 'tools/call', { name, arguments: args })
      return response.text()
    }
    const initial = await (await callMcp(`Bearer ${key}`)).text()
    expect(initial).toContain('listFindingTypes')
    expect(initial).toContain('getVulnerabilitySummary')
    expect(initial).not.toContain('updateFindingStatus')
    expect(initial).not.toContain('deleteAsset')
    expect(await invoke('listFindingTypes')).toContain('false-positive')
    expect(await invoke('getCveDetails', { cveId: cve })).toContain('versionEndExcluding')
    const summary = await invoke('getVulnerabilitySummary', { topN: 2 })
    expect(summary).toContain(visibleName)
    expect(summary).not.toContain(hiddenName)
    const highCve = 'CVE-2099-08124'
    extraVulnerabilities.push(
      (
        await payload.create({
          collection: 'vulnerabilities',
          data: {
            cve: highCve,
            cvssScore: 9.8,
            cvssSeverity: 'CRITICAL',
            products: ['ultraplc9200'],
            productTokens: ['ultra', 'plc', '9200'],
            affected: [
              {
                part: 'a',
                vendor: 'otherworks',
                product: 'ultra_plc_9200_firmware',
                version: '*',
                versionStartIncluding: '2.0',
                versionEndExcluding: '3.0',
              },
            ],
          },
        })
      ).id,
    )
    const high = await payload.create({
      collection: 'assets',
      data: {
        name: `MCP high severity ${randomUUID()}`,
        site: sites[0],
        assetClass: (await payload.findByID({ collection: 'assets', id: assets[0] })).assetClass,
        status: 'unknown',
        vendor: 'OtherWorks',
        model: 'Ultra PLC 9200',
        firmwareVersion: '2.5',
      },
    })
    assets.push(high.id)
    await payload.update({
      collection: 'assets',
      id: high.id,
      data: { vulnerabilityCount: 1 },
      context: { vulnerabilityCountSync: true },
    })
    const severityResponse = await invoke('getVulnerabilitySummary', {
      topN: 2,
      sortBy: 'severity',
    })
    const severity = JSON.parse(
      JSON.parse(severityResponse.split('\ndata: ')[1].split('\n')[0]).result.content[0].text,
    )
    expect(severity.rankedBy).toBe('severity')
    expect(severity.top[0]).toMatchObject({
      assetID: high.id,
      highestCvssScore: 9.8,
      severities: { CRITICAL: 1 },
    })
    const denied = await invoke('listOtterVersions')
    expect(denied).not.toContain('binaryDigest')
    expect(await invoke('listScanners')).not.toContain('encryptedCredentials')
    expect(await invoke('listChanges')).not.toContain('changeNumber')

    await payload.update({
      collection: 'payload-mcp-api-keys',
      id: keyID,
      data: {
        'payload-mcp-tool': {
          updateFindingStatus: true,
          bulkUpdateFindings: true,
          updateAsset: true,
          addTags: true,
          removeTags: true,
          deleteAsset: true,
        },
      },
      overrideAccess: false,
      user: admin,
    })
    const stillReadOnly = await invoke('updateFindingStatus', {
      assetID: assets[0],
      cveId: cve,
      revision: 0,
      status: 'false-positive',
      rationale: 'Wrong product family',
    })
    expect(stillReadOnly).toContain('Write access')
    expect(
      (
        await payload.find({
          collection: 'asset-vulnerability-reviews',
          where: { asset: { equals: assets[0] } },
        })
      ).totalDocs,
    ).toBe(0)

    await payload.update({
      collection: 'user-roles',
      id: roleID,
      data: { permissions: [{ site: sites[0], access: 'read-write' }] },
    })
    const hidden = await invoke('updateFindingStatus', {
      assetID: assets[1],
      cveId: cve,
      revision: 0,
      status: 'false-positive',
      rationale: 'Wrong product family',
    })
    expect(hidden).toContain('Not Found')
    const reviewed = await invoke('updateFindingStatus', {
      assetID: assets[0],
      cveId: cve,
      revision: 0,
      status: 'false-positive',
      rationale: 'Wrong product family',
    })
    expect(reviewed).toContain('false-positive')
    const saved = (await payload.find({ collection: 'asset-vulnerability-reviews' })).docs[0]
    expect(saved).toMatchObject({
      asset: assets[0],
      status: 'dismissed',
      disposition: 'false-positive',
      rationale: 'Wrong product family',
      reviewerID: readerID,
    })
    const audit = await payload.find({
      collection: 'audit-logs',
      where: {
        and: [
          { targetCollection: { equals: 'asset-vulnerability-reviews' } },
          { action: { equals: 'custom' } },
          { asset: { equals: assets[0] } },
        ],
      },
      limit: 1,
    })
    expect(audit.docs[0].actorID).toBe(readerID)
    expect(JSON.stringify(audit.docs[0].changes)).toContain('Wrong product family')
    expect(await invoke('getVulnerabilitySummary')).toContain('false-positive')
    const stale = await invoke('updateFindingStatus', {
      assetID: assets[0],
      cveId: cve,
      revision: 0,
      status: 'not-applicable',
      rationale: 'Other reason',
    })
    expect(stale).toContain('changed')
    const result = await invoke('bulkUpdateFindings', {
      findings: [
        { assetID: assets[0], cveId: cve, revision: 1 },
        { assetID: assets[1], cveId: cve, revision: 0 },
      ],
      status: 'not-applicable',
      rationale: 'Not this model',
    })
    expect(result).toContain('different decision')
    expect(result).toContain('Not Found')
    expect(
      (
        await payload.findByID({
          collection: 'asset-vulnerability-reviews',
          id: saved.id,
        })
      ).disposition,
    ).toBe('false-positive')

    const another = await payload.create({
      collection: 'assets',
      data: {
        name: `MCP second ${randomUUID()}`,
        site: sites[0],
        assetClass: (await payload.findByID({ collection: 'assets', id: assets[0] })).assetClass,
        status: 'unknown',
        vendor: 'Siemens',
        model: 'SIMATIC S7-1500',
        firmwareVersion: '2.5',
      },
    })
    assets.push(another.id)
    const bulkSuccess = await invoke('bulkUpdateFindings', {
      findings: [{ assetID: another.id, cveId: cve, revision: 0 }],
      status: 'confirmed',
      rationale: 'Version is in affected range',
    })
    expect(bulkSuccess).toContain('\\"ok\\":true')
    expect(
      await invoke('updateFindingStatus', {
        assetID: another.id,
        cveId: cve,
        revision: 1,
        status: 'remediated',
        rationale: 'Verified firmware was updated',
      }),
    ).toContain('resolved')
    const otherReview = (
      await payload.find({
        collection: 'asset-vulnerability-reviews',
        where: { asset: { equals: another.id } },
      })
    ).docs[0]
    expect(otherReview).toMatchObject({
      status: 'resolved',
      rationale: 'Verified firmware was updated',
      reviewerID: readerID,
    })
    const tag = await payload.create({
      collection: 'tags',
      data: { name: `MCP triaged ${randomUUID()}`, manual: true, color: '#64748B' },
    })
    tags.push(tag.id)
    expect(
      await invoke('addTags', {
        assetID: assets[0],
        tagNames: ['Missing MCP tag'],
      }),
    ).toContain('must already exist')
    expect(await invoke('addTags', { assetID: assets[0], tagNames: [tag.name] })).toContain(tag.id)
    expect(
      (await payload.findByID({ collection: 'assets', id: assets[0], depth: 0 })).manualTags,
    ).toContain(tag.id)
    expect(await invoke('removeTags', { assetID: assets[0], tagNames: [tag.name] })).not.toContain(
      tag.id,
    )

    const renamed = await invoke('updateAsset', {
      assetID: assets[0],
      data: { name: `Renamed ${visibleName}`, purdueLevels: ['0'] },
    })
    expect(renamed).toContain(`Renamed ${visibleName}`)
    expect((await payload.findByID({ collection: 'assets', id: assets[0] })).purdueLevels).toEqual([
      '0',
    ])
    const blockedTransfer = await invoke('updateAsset', {
      assetID: assets[0],
      data: { site: sites[1] },
      reason: 'Moving hardware',
    })
    expect(blockedTransfer).toContain('destination site')
    expect((await payload.findByID({ collection: 'assets', id: assets[0] })).site).toMatchObject({
      id: sites[0],
    })
    await payload.update({
      collection: 'user-roles',
      id: roleID,
      data: {
        permissions: [
          { site: sites[0], access: 'read-write' },
          { site: sites[1], access: 'read-write' },
        ],
      },
    })
    await invoke('updateAsset', {
      assetID: assets[0],
      data: { site: sites[1] },
      reason: 'Moving hardware to the other site',
    })
    expect((await payload.findByID({ collection: 'assets', id: assets[0] })).site).toMatchObject({
      id: sites[1],
    })
    expect(
      (await payload.findByID({ collection: 'asset-vulnerability-reviews', id: saved.id })).site,
    ).toBe(sites[1])
    await invoke('updateAsset', {
      assetID: assets[0],
      data: { site: sites[0] },
      reason: 'Restoring the original site',
    })
    expect((await payload.findByID({ collection: 'assets', id: assets[0] })).site).toMatchObject({
      id: sites[0],
    })
    const toDelete = await payload.create({
      collection: 'assets',
      data: {
        name: `MCP trash ${randomUUID()}`,
        site: sites[0],
        assetClass: (await payload.findByID({ collection: 'assets', id: assets[0] })).assetClass,
        status: 'unknown',
      },
    })
    assets.push(toDelete.id)
    expect(await invoke('deleteAsset', { assetID: toDelete.id })).toContain('deletedAt')
    expect(
      (
        await payload.find({
          collection: 'assets',
          trash: true,
          where: { id: { equals: toDelete.id } },
        })
      ).docs[0].deletedAt,
    ).toBeTruthy()
    expect(
      (
        await payload.find({
          collection: 'assets',
          where: { id: { equals: toDelete.id } },
        })
      ).docs,
    ).toHaveLength(0)
    await payload.update({
      collection: 'user-roles',
      id: roleID,
      data: { permissions: [{ site: sites[0], access: 'read' }] },
    })
    await payload.delete({ collection: 'asset-vulnerability-reviews', id: saved.id })
    await payload.delete({ collection: 'asset-vulnerability-reviews', id: otherReview.id })
  })

  it('keeps later summary pages inside the MCP key owner’s site scope', async () => {
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const visibleSite = new ObjectId(sites[0])
    const hiddenSite = new ObjectId(sites[1])
    const visibleAsset = new ObjectId(assets[0])
    const hiddenAsset = new ObjectId(assets[1])
    const sourceAsset = await payload.findByID({ collection: 'assets', id: assets[0], depth: 0 })
    const assetClass = new ObjectId(
      typeof sourceAsset.assetClass === 'string'
        ? sourceAsset.assetClass
        : sourceAsset.assetClass.id,
    )
    const now = new Date()
    const extraAssets = Array.from({ length: 100 }, (_, index) => ({
      _id: new ObjectId(),
      uuid: randomUUID(),
      name: `Paged MCP asset ${index} ${randomUUID()}`,
      site: visibleSite,
      assetClass,
      lifecycle: 'active',
      status: 'unknown',
      vulnerabilityCount: 0,
      createdAt: now,
      updatedAt: now,
    }))
    const lateHiddenAsset = {
      ...extraAssets[0],
      _id: new ObjectId(),
      uuid: randomUUID(),
      name: `Paged MCP hidden ${randomUUID()}`,
      site: hiddenSite,
      vulnerabilityCount: 1,
    }
    const reviews = Array.from({ length: 101 }, (_, index) => ({
      _id: new ObjectId(),
      asset: visibleAsset,
      site: visibleSite,
      cve: `CVE-2098-${10000 + index}`,
      status: 'dismissed',
      revision: 1,
      reviewerID: readerID,
      decidedAt: now,
      createdAt: now,
      updatedAt: now,
    }))
    const hiddenReview = {
      ...reviews[0],
      _id: new ObjectId(),
      asset: hiddenAsset,
      site: hiddenSite,
    }
    const storedAssets = payload.db.collections.assets.collection
    const storedReviews = payload.db.collections['asset-vulnerability-reviews'].collection
    const admin = await payload.findByID({ collection: 'users', id: adminID })
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { mcpEnabled: true },
      overrideAccess: false,
      user: admin,
    })
    try {
      await storedAssets.insertMany([...extraAssets, lateHiddenAsset])
      await storedReviews.insertMany([...reviews, hiddenReview])
      const find = vi.spyOn(payload, 'find')
      try {
        const response = await callMcp(`Bearer ${key}`, 'tools/call', {
          name: 'getVulnerabilitySummary',
          arguments: { topN: 5 },
        })
        expect(response.status).toBe(200)
        const body = await response.text()
        const summary = JSON.parse(
          JSON.parse(body.split('\ndata: ')[1].split('\n')[0]).result.content[0].text,
        )
        expect(summary.assets).toBeGreaterThanOrEqual(101)
        expect(summary.byStatus.dismissed).toBe(101)
        expect(summary.partial).toBe(false)
        expect(summary.top).toContainEqual(expect.objectContaining({ assetID: assets[2] }))
        expect(body).not.toContain(lateHiddenAsset.name)
        const paged = find.mock.calls.filter(
          ([args]) =>
            (args.collection === 'assets' || args.collection === 'asset-vulnerability-reviews') &&
            'and' in (args.where ?? {}) &&
            (args.where as { and: unknown[] }).and.some(
              (condition) => 'id' in (condition as object),
            ),
        )
        expect(paged.some(([args]) => args.collection === 'assets')).toBe(true)
        expect(paged.some(([args]) => args.collection === 'asset-vulnerability-reviews')).toBe(true)
        expect(
          paged.every(([args]) => args.overrideAccess === false && args.req?.user?.id === readerID),
        ).toBe(true)
      } finally {
        find.mockRestore()
      }
    } finally {
      await storedReviews.deleteMany({
        _id: { $in: [...reviews, hiddenReview].map(({ _id }) => _id) },
      })
      await storedAssets.deleteMany({
        _id: { $in: [...extraAssets, lateHiddenAsset].map(({ _id }) => _id) },
      })
    }
  })

  it('authenticates a regenerated key saved through the REST update path', async () => {
    const request = (apiKey: string | null) =>
      handleEndpoints({
        config: payload.config,
        path: `/api/payload-mcp-api-keys/${keyID}`,
        request: new Request(`http://localhost/api/payload-mcp-api-keys/${keyID}`, {
          method: 'PATCH',
          headers: {
            Authorization: `users API-Key ${adminKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ apiKey, enableAPIKey: true }),
        }),
      })
    expect((await request('short-key-12')).status).toBe(400)
    const admin = await payload.findByID({ collection: 'users', id: adminID })
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { mcpEnabled: true },
      overrideAccess: false,
      user: admin,
    })
    expect((await callMcp(`Bearer ${key}`)).status).toBe(200)

    const nextKey = randomUUID()
    const response = await request(nextKey)
    expect(response.status).toBe(200)
    await expect(callMcp(`Bearer ${key}`)).rejects.toMatchObject({ status: 401 })
    expect((await callMcp(`Bearer ${nextKey}`)).status).toBe(200)
    const http = await handleEndpoints({
      config: payload.config,
      path: '/api/mcp',
      request: new Request('http://localhost/api/mcp', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${nextKey}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      }),
    })
    expect(http.status).toBe(200)
    expect(await http.text()).toContain('findAssets')
    expect((await request(null)).status).toBe(200)
    await expect(callMcp(`Bearer ${nextKey}`)).rejects.toMatchObject({ status: 401 })
  })

  it('serves per-asset vulnerability reads only to users with access to that site', async () => {
    const read = (id: string, authorization?: string) =>
      handleEndpoints({
        config: payload.config,
        path: `/api/assets/${id}/vulnerabilities`,
        request: new Request(`http://localhost/api/assets/${id}/vulnerabilities`, {
          headers: authorization ? { Authorization: authorization } : {},
        }),
      })
    expect((await read(assets[0])).status).toBe(401)
    expect((await read(assets[0], `payload-mcp-api-keys API-Key ${key}`)).status).toBe(401)
    const authorized = await read(assets[0], `users API-Key ${readerKey}`)
    expect(authorized.status).toBe(200)
    expect(await authorized.json()).toMatchObject({
      findings: [{ assetID: assets[0], match: { cve } }],
      resolved: [],
    })
    expect((await read(assets[1], `users API-Key ${readerKey}`)).status).toBe(404)
  })
})
