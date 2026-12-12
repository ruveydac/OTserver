import type { CollectionConfig } from 'payload'
import { adminOnly, hideFromNonAdmins } from '../access/authorization'
import { importMetadataEndpoint } from '../metadata/import'

export const DeviceCatalog: CollectionConfig = {
  slug: 'device-catalog',
  labels: { singular: 'Device catalog', plural: 'Device catalog' },
  access: { read: adminOnly, create: () => false, update: () => false, delete: () => false },
  admin: {
    group: 'Settings',
    hidden: hideFromNonAdmins,
    useAsTitle: 'revision',
    defaultColumns: ['revision', 'manufacturerCount', 'deviceCount', 'updatedAt'],
    components: { beforeList: ['@/components/DeviceCatalogImporter'] },
  },
  endpoints: [
    {
      path: '/import',
      method: 'post',
      handler: importMetadataEndpoint,
      custom: {
        openapi: {
          summary: 'Import device catalog',
          description:
            'Administrator-only upsert of manufacturer/device JSON files by canonical UUID. All files are validated before any write; omitted IDs are preserved. The snapshot, audit event, and reclassification commit atomically. JSON payload up to 8 MiB.',
          security: [{ PayloadToken: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['files'],
                  properties: {
                    files: {
                      type: 'array',
                      minItems: 1,
                      maxItems: 50,
                      items: {
                        type: 'object',
                        required: ['name', 'content'],
                        properties: {
                          name: { type: 'string', maxLength: 255 },
                          content: {
                            type: 'object',
                            description: 'Manufacturer or device JSON document',
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          responses: {
            '200': { description: 'Import counts, revision, and changed flag' },
            '400': { description: 'Invalid file, schema violation, or conflicting duplicate IDs' },
            '403': { description: 'Administrator access required' },
            '409': { description: 'Concurrent catalog write in progress' },
            '413': { description: 'Payload or resulting catalog too large' },
            '415': { description: 'Content-Type is not application/json' },
          },
        },
      },
    },
  ],
  fields: [
    { name: 'id', type: 'text', required: true },
    { name: 'revision', type: 'text', required: true, admin: { readOnly: true } },
    { name: 'manufacturerCount', type: 'number', required: true, admin: { readOnly: true } },
    { name: 'deviceCount', type: 'number', required: true, admin: { readOnly: true } },
    { name: 'catalog', type: 'json', required: true, admin: { hidden: true } },
    {
      name: 'catalogTables',
      type: 'ui',
      admin: { components: { Field: '@/components/DeviceCatalogTables' } },
    },
  ],
}
