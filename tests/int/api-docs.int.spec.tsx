import { randomUUID } from 'node:crypto'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { getPayload, type Payload } from 'payload'

import config from '@/payload.config'
import * as apiDocs from '@/apiDocs/openapi'
import { GET } from '@/app/(payload)/api-docs/openapi.json/route'
import ApiDocsView from '@/components/ApiDocsView'

vi.mock('@payloadcms/next/templates', () => ({
  DefaultTemplate: ({ children }: { children: React.ReactNode }) => children,
}))
vi.mock('@payloadcms/ui', () => ({
  Gutter: ({ children }: { children: React.ReactNode }) => children,
  Link: ({ children, href }: { children: React.ReactNode; href: string }) =>
    createElement('a', { href }, children),
}))

describe('API documentation', () => {
  let payload: Payload
  let roleID: string
  let userID: string
  let adminUserID: string
  const apiKey = randomUUID()
  const adminApiKey = randomUUID()

  beforeAll(async () => {
    payload = await getPayload({ config })
    const role = await payload.create({
      collection: 'user-roles',
      data: { name: `API documentation reader ${randomUUID()}`, permissions: [] },
    })
    roleID = role.id
    const user = await payload.create({
      collection: 'users',
      data: {
        apiKey,
        enableAPIKey: true,
        email: `api-docs-${randomUUID()}@example.test`,
        password: randomUUID(),
        role: roleID,
      },
    })
    userID = user.id
    const adminRoles = await payload.find({
      collection: 'user-roles',
      where: { name: { equals: 'Admin' } },
      limit: 1,
    })
    const adminUser = await payload.create({
      collection: 'users',
      data: {
        apiKey: adminApiKey,
        enableAPIKey: true,
        email: `api-docs-admin-${randomUUID()}@example.test`,
        password: randomUUID(),
        role: adminRoles.docs[0].id,
      },
    })
    adminUserID = adminUser.id
  })

  afterAll(async () => {
    if (adminUserID) await payload.delete({ collection: 'users', id: adminUserID })
    if (userID) await payload.delete({ collection: 'users', id: userID })
    if (roleID) await payload.delete({ collection: 'user-roles', id: roleID })
  })

  it('does not expose the plugin spec or docs UI without authentication', async () => {
    const configured = await config
    expect(configured.endpoints?.some(({ path }) => path === '/openapi.json')).toBe(false)
    expect(configured.endpoints?.some(({ path }) => path === '/docs')).toBe(false)

    for (const authorization of [undefined, 'Otter not-a-user']) {
      const response = await GET(
        new Request('http://localhost/api-docs/openapi.json', {
          headers: authorization ? { Authorization: authorization } : {},
        }),
      )
      expect(response.status).toBe(401)
      expect(response.headers.get('cache-control')).toBe('private, no-store')
    }
  })

  it('generates only the inventory reference for a non-admin user without leaking credentials', async () => {
    const response = await GET(
      new Request('http://localhost/api-docs/openapi.json', {
        headers: { Authorization: `users API-Key ${apiKey}` },
      }),
    )
    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toBe('private, no-store')
    const document = await response.json()
    expect(document.openapi).toMatch(/^3\.1\./)
    expect(document.components.securitySchemes.PayloadToken).toMatchObject({
      type: 'apiKey',
      in: 'header',
      name: 'Authorization',
    })
    expect(document.components.securitySchemes.OtterMachine).toMatchObject({
      type: 'apiKey',
      in: 'header',
      name: 'Authorization',
    })
    expect(document.components.securitySchemes.McpBearer).toBeUndefined()
    expect(document.components.schemas.SiteTypes).toMatchObject({ type: 'object' })
    expect(document.paths['/api/assets/{id}/vulnerabilities'].get).toMatchObject({
      summary: 'Read asset vulnerability findings',
      security: [{ PayloadToken: [] }],
    })
    const expectedPaths = [
      // Inventory collections and their custom actions
      '/api/assets',
      '/api/sites',
      '/api/asset-classes',
      '/api/tags',
      '/api/tag-groups',
      '/api/asset-imports',
      '/api/assets/bulk-tags',
      '/api/assets/{id}/identity',
      '/api/assets/{id}/vulnerability-review',
      '/api/assets/{id}/confirm-class',
      '/api/assets/{id}/inventory-review',
      '/api/assets/export-csv',
      '/api/assets/export-inventory-csv',
      '/api/assets/export-vulnerabilities-csv',
      '/api/assets/export-vulnerability-management-csv',
      '/api/assets/export-vulnerability-audit-csv',
      '/api/asset-imports/{id}/retry',
      // Self-service auth and health
      '/api/users/login',
      '/api/users/me',
      '/api/users/access',
      '/api/health/ready',
      '/health/live',
      '/api-docs/openapi.json',
    ]
    expect(Object.keys(document.paths)).toEqual(expect.arrayContaining(expectedPaths))
    // Access-control/configuration collections and restricted routes stay hidden from non-admins.
    for (const hiddenPath of [
      '/api/users',
      '/api/user-roles',
      '/api/site-types',
      '/api/virtual-systems',
      '/api/changes',
      '/api/audit-logs',
      '/api/device-catalog',
      '/api/asset-fields',
      '/api/otter-scanners',
      '/api/otter-profiles',
      '/api/globals/application-settings',
      '/api/payload-jobs',
      '/api/payload-jobs/run',
      '/api/device-catalog/import',
      '/api/vulnerability-feeds/refresh',
      '/api/operations',
      '/api/mcp',
      '/api/otter/v1/overview',
      '/api/otter/v1/enroll',
      '/api/users/init',
      '/api/users/first-register',
    ])
      expect(Object.keys(document.paths)).not.toContain(hiddenPath)
    expect(Object.keys(document.paths)).not.toContain('/api/openapi.json')
    expect(Object.keys(document.paths)).not.toContain('/api/docs')
    // No config-level path may be emitted without the /api prefix Payload mounts it under.
    expect(
      Object.keys(document.paths).filter(
        (path) =>
          !path.startsWith('/api/') && path !== '/health/live' && path !== '/api-docs/openapi.json',
      ),
    ).toEqual([])
    const contents = JSON.stringify(document)
    expect(contents).not.toContain(apiKey)
    expect(contents).not.toContain('credentialHash')
    expect(contents).not.toContain('enrollmentTokenHash')
    expect(contents).not.toContain('encryptedCredentials')
    expect(contents).not.toContain('apiKeyIndex')
    expect(contents).not.toContain('"apiKey":')
    expect(contents).not.toContain('configSnapshot')
    expect(contents).not.toContain('importOverridesSnapshot')
    for (const [, name] of contents.matchAll(/"#\/components\/schemas\/([^"]+)"/g))
      expect(document.components.schemas).toHaveProperty(name)
  })

  it('generates the complete route reference for an administrator without leaking credentials', async () => {
    const response = await GET(
      new Request('http://localhost/api-docs/openapi.json', {
        headers: { Authorization: `users API-Key ${adminApiKey}` },
      }),
    )
    expect(response.status).toBe(200)
    const document = await response.json()
    expect(document.components.securitySchemes.McpBearer).toMatchObject({
      type: 'http',
      scheme: 'bearer',
    })
    expect(document.components.securitySchemes.OtterMachine).toMatchObject({
      type: 'apiKey',
      in: 'header',
      name: 'Authorization',
    })
    const expectedPaths = [
      '/api/assets',
      '/api/sites',
      '/api/asset-classes',
      '/api/tags',
      '/api/tag-groups',
      '/api/asset-imports',
      '/api/virtual-systems',
      '/api/changes',
      '/api/site-types',
      '/api/users',
      '/api/user-roles',
      '/api/audit-logs',
      '/api/vulnerabilities',
      '/api/device-catalog',
      '/api/asset-fields',
      '/api/otter-scanners',
      '/api/otter-profiles',
      '/api/globals/application-settings',
      '/api/users/login',
      '/api/users/me',
      '/api/users/access',
      '/api/users/init',
      '/api/users/first-register',
      '/api/payload-jobs',
      '/api/payload-jobs/run',
      '/api/payload-jobs/handle-schedules',
      '/api/assets/bulk-tags',
      '/api/assets/{id}/identity',
      '/api/assets/{id}/vulnerability-review',
      '/api/assets/{id}/confirm-class',
      '/api/assets/{id}/inventory-review',
      '/api/assets/export-csv',
      '/api/assets/export-inventory-csv',
      '/api/assets/export-vulnerabilities-csv',
      '/api/assets/export-vulnerability-management-csv',
      '/api/assets/export-vulnerability-audit-csv',
      '/api/assets/migrate-identity',
      '/api/virtual-systems/{id}/inventory-review',
      '/api/changes/assignees',
      '/api/asset-imports/{id}/retry',
      '/api/device-catalog/import',
      '/api/vulnerability-feeds/control',
      '/api/vulnerability-feeds/refresh',
      '/api/vulnerability-feeds/stop',
      '/api/vulnerability-feeds/offline/check',
      '/api/vulnerability-feeds/offline/import',
      '/api/otter-releases/control',
      '/api/otter-releases/refresh',
      '/api/health/ready',
      '/api/operations',
      '/health/live',
      '/api-docs/openapi.json',
      '/api/otter/v1/overview',
      '/api/otter/v1/enroll',
      '/api/otter/v1/poll',
      '/api/otter/v1/passive-status',
      '/api/otter/v1/credentials/rotate',
      '/api/otter/v1/scanners',
      '/api/otter/v1/scanners/{id}',
      '/api/otter/v1/scanners/{id}/revoke',
      '/api/otter/v1/scanners/{id}/reenroll',
      '/api/otter/v1/runs',
      '/api/otter/v1/runs/{id}/cancel',
      '/api/otter/v1/runs/{id}/start',
      '/api/otter/v1/runs/{id}/heartbeat',
      '/api/otter/v1/runs/{id}/finish',
      '/api/otter/v1/updates',
      '/api/otter/v1/updates/releases',
      '/api/otter/v1/updates/{id}/binary',
      '/api/otter/v1/updates/{id}/status',
      '/api/otter/v1/profiles/{id}/credentials',
      '/api/mcp',
    ]
    expect(Object.keys(document.paths)).toEqual(expect.arrayContaining(expectedPaths))
    expect(
      Object.keys(document.paths).filter(
        (path) =>
          !path.startsWith('/api/') && path !== '/health/live' && path !== '/api-docs/openapi.json',
      ),
    ).toEqual([])
    const contents = JSON.stringify(document)
    expect(contents).not.toContain(adminApiKey)
    expect(contents).not.toContain('credentialHash')
    expect(contents).not.toContain('enrollmentTokenHash')
    expect(contents).not.toContain('encryptedCredentials')
    expect(contents).not.toContain('apiKeyIndex')
    expect(contents).not.toContain('"apiKey":')
    expect(contents).not.toContain('configSnapshot')
    expect(contents).not.toContain('importOverridesSnapshot')
    for (const [, name] of contents.matchAll(/"#\/components\/schemas\/([^"]+)"/g))
      expect(document.components.schemas).toHaveProperty(name)
  })

  it('shows the generated endpoints and practical examples inside the admin view', async () => {
    await expect(
      ApiDocsView({
        payload,
        initPageResult: {
          req: { user: null },
          permissions: {},
          visibleEntities: { collections: [], globals: [] },
        },
      } as never),
    ).rejects.toThrow()

    await expect(
      ApiDocsView({
        payload,
        initPageResult: {
          req: { user: { otterScannerID: 'scanner-1' } },
          permissions: {},
          visibleEntities: { collections: [], globals: [] },
        },
      } as never),
    ).rejects.toThrow()

    const user = await payload.findByID({ collection: 'users', id: userID })
    const html = renderToStaticMarkup(
      await ApiDocsView({
        payload,
        initPageResult: {
          req: { user, payload, context: {} },
          permissions: {},
          visibleEntities: { collections: [], globals: [] },
        },
      } as never),
    )
    expect(html).toContain('API documentation')
    expect(html).toContain('POST')
    expect(html).toContain('/api/assets')
    expect(html).toContain('where[site][equals]')
    expect(html).toContain('/api/assets/ASSET_ID/vulnerabilities')
    expect(html).toContain('/api-docs/openapi.json')
    // This reader is not an administrator: scanner/admin sections are hidden.
    expect(html).not.toContain('/api/otter/v1/enroll')
    expect(html).not.toContain('Administrator maintenance')
    expect(html).toContain('/api/mcp')
    expect(html).toContain('/api/health/ready')
    expect((await apiDocs.getApiDocument(payload)).paths?.['/api/assets']).toBeDefined()

    const adminUser = await payload.findByID({ collection: 'users', id: adminUserID })
    const adminHtml = renderToStaticMarkup(
      await ApiDocsView({
        payload,
        initPageResult: {
          req: { user: adminUser, payload, context: {} },
          permissions: {},
          visibleEntities: { collections: [], globals: [] },
        },
      } as never),
    )
    expect(adminHtml).toContain('Otter scanner API')
    expect(adminHtml).toContain('/api/otter/v1/enroll')
    expect(adminHtml).toContain('Administrator maintenance')
    expect(adminHtml).toContain('/api/device-catalog/import')
    expect(apiDocs.filterUserApiDocument({})).toEqual({})
  })

  it('handles missing operation metadata and an empty OpenAPI paths object', async () => {
    const getApiDocument = vi.spyOn(apiDocs, 'getApiDocument')
    getApiDocument
      .mockReturnValueOnce({
        paths: {
          '/api/assets': {
            get: { summary: 'List assets' },
            post: {},
            patch: { summary: 42 },
            put: null,
            delete: 'invalid operation',
            options: { summary: 'Not an inventory method' },
          },
          '/empty': null,
        },
      } as never)
      .mockReturnValueOnce({ paths: null } as never)

    try {
      const user = await payload.findByID({ collection: 'users', id: userID })
      const props = {
        payload,
        initPageResult: {
          req: { user },
          permissions: {},
          visibleEntities: { collections: [], globals: [] },
        },
      } as never

      const html = renderToStaticMarkup(await ApiDocsView(props))
      expect(html).toContain('List assets')
      expect(html).toContain('invalid operation')
      expect(html).not.toContain('Not an inventory method')

      const emptyHtml = renderToStaticMarkup(await ApiDocsView(props))
      expect(emptyHtml).toContain('No endpoints are available in this reference.')
    } finally {
      getApiDocument.mockRestore()
    }
  })

  it('rejects requests for an unconfigured OpenAPI plugin', async () => {
    await expect(apiDocs.getApiDocument({ config: {} } as Payload)).rejects.toThrow(
      'The OpenAPI plugin is not configured.',
    )
  })
})
