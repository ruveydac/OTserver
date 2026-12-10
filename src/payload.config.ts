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
      metadata: { title: 'OTserver API', version: '1.0.0' },
      openapiVersion: '3.1',
      serve: false,
      filters: {
        include: ['assets', 'sites', 'asset-classes', 'tags', 'tag-groups', 'asset-imports'],
        includeHidden: true,
        includeAuth: false,
        includeCustom: false,
        includeJobs: false,
        includeVersions: false,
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
            const schemas = document.components!.schemas!
            document.paths!['/api/assets/{id}/vulnerabilities'] = {
              get: {
                summary: 'Read asset vulnerability findings',
                description:
                  'Returns open findings and resolved history for an accessible asset and its active installed modules. Dismissed findings are excluded.',
                security: [{ PayloadToken: [] }],
                parameters: [
                  {
                    name: 'id',
                    in: 'path',
                    required: true,
                    schema: { type: 'string' },
                    description: 'Asset document ID',
                  },
                ],
                responses: {
                  '200': {
                    description: 'Open findings and resolved history',
                    content: {
                      'application/json': {
                        schema: {
                          type: 'object',
                          properties: {
                            findings: {
                              type: 'array',
                              items: {
                                type: 'object',
                                properties: {
                                  assetID: { type: 'string' },
                                  assetName: { type: 'string' },
                                  status: { type: 'string', enum: ['unconfirmed', 'confirmed'] },
                                  assessment: { type: 'string' },
                                  match: {
                                    type: 'object',
                                    properties: {
                                      cve: { type: 'string' },
                                      cvssScore: { type: 'number' },
                                      cvssSeverity: { type: 'string' },
                                      knownExploited: { type: 'boolean' },
                                      version: { type: 'string' },
                                      constraint: { type: 'string' },
                                    },
                                  },
                                },
                              },
                            },
                            resolved: {
                              type: 'array',
                              items: {
                                type: 'object',
                                properties: {
                                  assetID: { type: 'string' },
                                  cve: { type: 'string' },
                                  decidedAt: { type: 'string', format: 'date-time' },
                                },
                              },
                            },
                          },
                        },
                      },
                    },
                  },
                  '401': { description: 'Authentication required' },
                  '404': { description: 'Asset not found or not accessible' },
                },
              },
            }
            // Relationships can reference collections deliberately omitted from this inventory spec.
            for (const [, name] of JSON.stringify(document).matchAll(
              /"\$ref":"#\/components\/schemas\/([^"]+)"/g,
            ))
              schemas[name] ??= {
                type: 'object',
                additionalProperties: true,
                description: 'Related document omitted from this inventory reference.',
              }
            return document
          },
        },
      ],
    }),
  ],
  endpoints: [
    { path: '/health/ready', method: 'get', handler: readiness },
    { path: '/operations', method: 'get', handler: workerDiagnostics },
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
