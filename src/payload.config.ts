import { mongooseAdapter } from '@payloadcms/db-mongodb'
import { mcpPlugin } from '@payloadcms/plugin-mcp'
import { openapi } from '@seshuk/payload-plugin-openapi'
import path from 'node:path'
import {
  APIError,
  buildConfig,
  UnauthorizedError,
  type Payload,
  type PayloadRequest,
} from 'payload'
import { z } from 'zod'

import { adminOnly, getAuthorization, hideFromNonAdmins } from './access/authorization'
import { readApplicationSettings } from './application/settings'
import { Assets } from './collections/Assets'
import { VirtualSystems } from './collections/VirtualSystems'
import { AssetClasses, initializeAssetClasses } from './collections/AssetClasses'
import { AssetImports } from './collections/AssetImports'
import { AssetFields } from './collections/AssetFields'
import { AssetObservations } from './collections/AssetObservations'
import { AssetVulnerabilityReviews } from './collections/AssetVulnerabilityReviews'
import { AuditLogs, withAudit } from './collections/AuditLogs'
import { Changes } from './collections/Changes'
import { Sites } from './collections/Sites'
import { SiteTypes, initializeSiteTypes } from './collections/SiteTypes'
import { initializeAuthorization, UserRoles } from './collections/UserRoles'
import { Users } from './collections/Users'
import { TopologyLinks } from './collections/TopologyLinks'
import { Vulnerabilities, VulnerabilityFeeds } from './collections/Vulnerabilities'
import { VulnerabilityFeedUploads } from './collections/VulnerabilityFeedUploads'
import { MAX_IMPORT_FILE_SIZE } from './importers/proneta'
import { MAX_OTTER_IMPORT_FILE_SIZE } from './importers/otserverOtter'
import { jobs } from './jobs/config'
import { WorkerLeases, WorkerHeartbeats } from './collections/WorkerState'
import { readiness, workerDiagnostics } from './jobs/diagnostics'
import { superviseWorker } from './jobs/worker'
import { migrations } from './migrations'
import { otterEndpoints } from './otter/controller'
import {
  NetworkEndpoints,
  ServiceBindings,
  AssetIdentifiers,
  AssetInstallations,
  IdentityCases,
} from './collections/Identity'
import {
  OtterPassiveFacts,
  OtterProfiles,
  OtterReleases,
  OtterRuns,
  OtterScanners,
  OtterSchedules,
  OtterUpdates,
} from './collections/Otter'
import { ApplicationSettings } from './globals/ApplicationSettings'
import { initializeMetadataCatalog } from './metadata/initialize'
import { DeviceCatalog } from './collections/DeviceCatalog'
import { initializeAssetTags, TagGroups, Tags } from './collections/Tags'
import { readAssetVulnerabilities } from './vulnerabilities/read'
import { mcpTools } from './mcp/tools'

const dirname = import.meta.dirname || path.resolve('src')

const initializeApplication = async (payload: Payload) => {
  await initializeSiteTypes(payload)
  await initializeAssetClasses(payload)
  await initializeAssetTags(payload)
  await initializeAuthorization(payload)
  await initializeMetadataCatalog(payload)

  const workerMode = process.env.OTSERVER_WORKER_MODE || 'standalone'
  if (workerMode !== 'standalone' && workerMode !== 'external')
    throw new Error('OTSERVER_WORKER_MODE must be standalone or external.')
  if (workerMode === 'external' || process.env.NODE_ENV === 'test') return

  const signal = new AbortController().signal
  for (const queue of ['imports', 'maintenance'] as const)
    void superviseWorker(payload, queue, signal)
}

export default buildConfig({
  jobs,
  plugins: [
    mcpPlugin({
      mcp: {
        tools: [
          {
            name: 'getAssetVulnerabilities',
            description:
              'Read open findings and resolved vulnerability history for an accessible asset and its installed modules.',
            parameters: z.object({ assetID: z.string().min(1) }).shape,
            handler: async ({ assetID }, req) => ({
              content: [
                {
                  type: 'text',
                  text: JSON.stringify(
                    await readAssetVulnerabilities(z.string().parse(assetID), req),
                  ),
                },
              ],
            }),
          },
          ...mcpTools,
        ],
      },
      collections: {
        assets: { enabled: { find: true } },
        sites: { enabled: { find: true } },
      },
      overrideAuth: async (req, getDefaultMcpAccessSettings) => {
        if ((await readApplicationSettings(req.payload, req)).mcpEnabled !== true)
          throw new UnauthorizedError()
        return getDefaultMcpAccessSettings()
      },
      overrideApiKeyCollection: (collection) =>
        withAudit({
          ...collection,
          labels: { singular: 'MCP key', plural: 'MCP keys' },
          admin: {
            ...collection.admin,
            group: 'Settings',
            hidden: hideFromNonAdmins,
            description:
              'Create the MCP key record first, then generate its API key on the saved record.',
          },
          access: {
            ...collection.access,
            admin: async ({ req }) => (await getAuthorization(req)).isAdmin,
            create: adminOnly,
            delete: adminOnly,
            read: adminOnly,
            unlock: adminOnly,
            update: adminOnly,
          },
          hooks: {
            ...collection.hooks,
            beforeValidate: [
              ...(collection.hooks?.beforeValidate || []),
              ({ data }) => {
                if (
                  typeof data?.apiKey === 'string' &&
                  data.apiKey.length > 0 &&
                  data.apiKey.length < 24
                )
                  throw new APIError('MCP keys must be at least 24 characters.', 400)
                return data
              },
            ],
          },
          fields: [
            ...collection.fields.map((field) => {
              if (field.type === 'collapsible' && field.label === 'Tools')
                return {
                  ...field,
                  fields: field.fields.map((group) =>
                    group.type === 'group' && 'name' in group && group.name === 'payload-mcp-tool'
                      ? {
                          ...group,
                          fields: group.fields.map((permission) =>
                            permission.type === 'checkbox' &&
                            [
                              'updateFindingStatus',
                              'bulkUpdateFindings',
                              'updateAsset',
                              'addTags',
                              'removeTags',
                              'deleteAsset',
                              'updateChange',
                            ].includes(permission.name)
                              ? { ...permission, defaultValue: false }
                              : permission,
                          ),
                        }
                      : group,
                  ),
                }
              if (
                field.type === 'collapsible' &&
                (field.label === 'Assets' || field.label === 'Sites')
              )
                return {
                  ...field,
                  fields: field.fields.map((group) =>
                    group.type === 'group'
                      ? {
                          ...group,
                          fields: group.fields.map((permission) =>
                            permission.type === 'checkbox' && permission.name === 'find'
                              ? { ...permission, defaultValue: true }
                              : permission,
                          ),
                        }
                      : group,
                  ),
                }
              if (field.type === 'relationship' && field.name === 'user')
                return {
                  ...field,
                  access: {
                    ...field.access,
                    create: async ({ req }: { req: PayloadRequest }) =>
                      (await getAuthorization(req)).isAdmin,
                  },
                }
              if (field.type === 'text' && field.name === 'label')
                return {
                  ...field,
                  admin: {
                    ...field.admin,
                    description:
                      'Enable MCP in Application settings, then connect your client to https://YOUR_OTSERVER_HOST/api/mcp (POST) with Authorization: Bearer <key>. Allow the read tools below.',
                  },
                }
              return field
            }),
            { name: 'enableAPIKey', type: 'checkbox', defaultValue: true },
            { name: 'apiKey', type: 'text', access: { create: () => false } },
          ],
        }),
    }),
    openapi({
      metadata: {
        title: 'OTserver API',
        version: '1.0.0',
        description:
          'REST API at /api for the OTserver inventory, plus the Otter scanner controller, MCP, and operations routes. Administrators receive this full document; other signed-in users receive only the inventory collections, self-service authentication, and health probes. An endpoint in this list is not a grant of permission: the server checks the caller principal (user JWT/API key, Otter machine credential, MCP key, enrollment token) and current site permissions on every request. Credential-bearing schema properties are removed from this document.',
      },
      openapiVersion: '3.1',
      serve: false,
      filters: {
        includeHidden: true,
        includeSystem: true,
        includeAuth: true,
        includeAdminAuth: true,
        includeCustom: true,
        includeJobs: true,
        includeVersions: true,
      },
      extensions: [
        {
          transform: (document) => {
            document.components!.securitySchemes!.PayloadToken = {
              type: 'apiKey',
              in: 'header',
              name: 'Authorization',
              description: 'Use JWT <token> or users API-Key <key>.',
            }
            document.components!.securitySchemes!.OtterMachine = {
              type: 'apiKey',
              in: 'header',
              name: 'Authorization',
              description:
                'Otter <machine-token> for enrolled scanners. Accepted only on /api/otter/v1/* and /api/asset-imports*, bound to the scanner exact site.',
            }
            document.components!.securitySchemes!.McpBearer = {
              type: 'http',
              scheme: 'bearer',
              bearerFormat: 'opaque',
              description:
                'MCP API key (Authorization: Bearer <key>). Acts as the key owner user; requires MCP enabled in Application settings. Not a REST credential.',
            }
            const schemas = document.components!.schemas!
            // Config-level custom endpoints are mounted under /api by Payload; the plugin emits them without the prefix.
            for (const [path, item] of Object.entries(document.paths!)) {
              if (path.startsWith('/api/')) continue
              delete document.paths![path]
              document.paths![`/api${path}`] = item
            }
            // Routes the plugin cannot see: the MCP transport and the two Next.js handlers outside /api dispatch.
            document.paths!['/api/mcp'] = {
              post: {
                summary: 'MCP JSON-RPC transport',
                description:
                  'Model Context Protocol endpoint (JSON-RPC tools/list and tools/call). Enabled per installation in Application settings and checked on every request. Read tools (asset/site find, vulnerability reads, scanner/version/change lists) are on by default per key; write tools (finding updates, asset update, tags, delete to Trash, change update) must be enabled separately on the key and additionally require the key owner current site permissions. Reviewer identity is always the authenticated key owner. The GET twin always answers the JSON-RPC -32000 method-not-allowed stub.',
                security: [{ McpBearer: [] }],
                requestBody: {
                  required: true,
                  content: {
                    'application/json': {
                      schema: {
                        type: 'object',
                        description: 'JSON-RPC 2.0 request (initialize, tools/list, tools/call)',
                      },
                    },
                  },
                },
                responses: {
                  '200': { description: 'JSON-RPC response' },
                  '401': { description: 'MCP disabled, or missing/invalid MCP key' },
                },
              },
              get: {
                summary: 'MCP stub (method not allowed)',
                description:
                  'Always returns {"jsonrpc":"2.0","error":{"code":-32000,"message":"Method not allowed."},"id":null}. MCP clients must use POST.',
                responses: { '200': { description: 'JSON-RPC -32000 error stub' } },
              },
            }
            document.paths!['/health/live'] = {
              get: {
                summary: 'Liveness probe',
                description:
                  'Unauthenticated Next.js route outside /api. Proves the process is up without touching the database. Distinct from GET /api/health/ready.',
                responses: {
                  '200': {
                    description: '{alive:true}',
                    content: {
                      'application/json': {
                        schema: {
                          type: 'object',
                          properties: { alive: { type: 'boolean' } },
                        },
                      },
                    },
                  },
                },
              },
            }
            document.paths!['/api-docs/openapi.json'] = {
              get: {
                summary: 'Download this OpenAPI document',
                description:
                  'This document, served on demand. Requires an authenticated user (JWT or users API key); Otter scanner and MCP principals are rejected. The plugin default /api/openapi.json and /api/docs endpoints are not exposed (serve:false).',
                security: [{ PayloadToken: [] }],
                responses: {
                  '200': { description: 'OpenAPI 3.1 JSON, Cache-Control: private, no-store' },
                  '401': { description: 'Authentication required' },
                },
              },
            }
            // Listing a route is not a grant, but credential field names must not leak through generated schemas.
            const secretProperty = (name: string) =>
              /credential|apikey|enrollmenttoken/i.test(name) ||
              ['hash', 'salt', 'configSnapshot', 'importOverridesSnapshot'].includes(name)
            const scrub = (node: unknown): void => {
              if (Array.isArray(node)) return node.forEach(scrub)
              if (!node || typeof node !== 'object') return
              const record = node as Record<string, unknown>
              if (record.properties && typeof record.properties === 'object') {
                for (const name of Object.keys(record.properties as Record<string, unknown>))
                  if (secretProperty(name))
                    delete (record.properties as Record<string, unknown>)[name]
              }
              if (Array.isArray(record.required))
                record.required = record.required.filter(
                  (name) => typeof name !== 'string' || !secretProperty(name),
                )
              Object.values(record).forEach(scrub)
            }
            scrub(schemas)
            // Relationships can reference schemas excluded from this document.
            for (const [, name] of JSON.stringify(document).matchAll(
              /"\$ref":"#\/components\/schemas\/([^"]+)"/g,
            ))
              schemas[name] ??= {
                type: 'object',
                additionalProperties: true,
                description: 'Related document not detailed in this reference.',
              }
            return document
          },
        },
      ],
    }),
  ],
  endpoints: [
    {
      path: '/health/ready',
      method: 'get',
      handler: readiness,
      custom: {
        openapi: {
          summary: 'Readiness probe',
          description:
            'Unauthenticated. Checks database reachability via the worker-leases collection. Returns 200 {ready:true} or 503 {ready:false}. Distinct from GET /health/live, which only proves the process is up.',
          responses: {
            '200': { description: '{ready:true}' },
            '503': { description: '{ready:false}' },
          },
        },
      },
    },
    {
      path: '/operations',
      method: 'get',
      handler: workerDiagnostics,
      custom: {
        openapi: {
          summary: 'Read worker and queue diagnostics',
          description:
            'Administrator-only. Heartbeats, pending/failed counts, and queue age for the imports and maintenance queues, plus vulnerability feed status and the last successful maintenance time.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description:
                '{queues:[{queue,heartbeatAt,healthy,oldestPendingAt,queueAgeSeconds,pending,failed}],feeds:[{source,lastSyncedAt,status}],lastSuccessfulMaintenanceAt}',
            },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    ...otterEndpoints,
  ],
  admin: {
    components: {
      afterNavLinks: [
        '@/components/TopologyNavLink',
        '@/components/LifecycleReviewNavLink',
        '@/components/ApiDocsNavLink',
      ],
      beforeDashboard: ['@/components/BeforeDashboard'],
      header: ['@/components/AssetSearchHeader'],
      graphics: {
        Icon: '@/components/Brand#Icon',
        Logo: '@/components/Brand#Logo',
      },
      logout: {
        Button: '@/components/LogoutButton',
      },
      views: {
        apiDocs: {
          Component: '@/components/ApiDocsView',
          path: '/api-docs',
        },
        purdue: {
          Component: '@/components/PurdueView',
          path: '/purdue',
        },
        inventoryQuality: {
          Component: '@/components/InventoryQualityView',
          path: '/inventory-quality',
        },
        lifecycleReview: {
          Component: '@/components/LifecycleReviewView',
          path: '/lifecycle-review',
        },
        reports: {
          Component: '@/components/ReportsView',
          path: '/reports',
        },
        custom: {
          Component: '@/components/TopologyView',
          path: '/topology',
        },
        otters: {
          Component: '@/components/OtterManagementView',
          path: '/otters',
        },
      },
    },
    importMap: {
      baseDir: dirname,
    },
    meta: {
      description: 'OTserver industrial asset inventory and discovery platform',
      icons: { icon: '/otserver-icon.svg' },
      titleSuffix: ' · OTserver',
    },
    user: Users.slug,
  },
  collections: [
    SiteTypes,
    Sites,
    AssetClasses,
    TagGroups,
    Tags,
    Assets,
    VirtualSystems,
    Changes,
    NetworkEndpoints,
    ServiceBindings,
    AssetIdentifiers,
    AssetInstallations,
    IdentityCases,
    AssetImports,
    OtterScanners,
    OtterReleases,
    OtterUpdates,
    OtterProfiles,
    OtterSchedules,
    OtterRuns,
    OtterPassiveFacts,
    UserRoles,
    Users,
    AssetObservations,
    AssetVulnerabilityReviews,
    TopologyLinks,
    Vulnerabilities,
    VulnerabilityFeedUploads,
    AuditLogs,
    WorkerLeases,
    WorkerHeartbeats,
    DeviceCatalog,
    AssetFields,
    VulnerabilityFeeds,
  ].map(withAudit),
  globals: [ApplicationSettings],
  db: mongooseAdapter({
    url: process.env.DATABASE_URL,
    migrationDir: path.resolve(dirname, 'migrations'),
    prodMigrations: migrations,
    // Identity and review uniqueness must exist before the first transaction or import can run.
    ensureIndexes: true,
  }),
  secret: process.env.OTSERVER_SECRET,
  onInit: initializeApplication,
  upload: {
    requestSizeLimit: 520 * 1024 * 1024,
    abortOnLimit: true,
    limits: {
      fileSize: Math.max(MAX_IMPORT_FILE_SIZE, MAX_OTTER_IMPORT_FILE_SIZE, 512 * 1024 * 1024),
    },
    preserveExtension: true,
    safeFileNames: true,
  },
  typescript: {
    outputFile: path.resolve(dirname, 'payload-types.ts'),
  },
})
