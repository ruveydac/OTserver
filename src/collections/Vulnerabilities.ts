import type { CollectionConfig } from 'payload'

import { adminOnly, hideFromNonAdmins } from '../access/authorization'
import {
  checkOffline,
  feedControl,
  importOffline,
  refreshFeeds,
  stopFeeds,
} from '../vulnerabilities/actions'

export const Vulnerabilities: CollectionConfig = {
  slug: 'vulnerabilities',
  access: {
    create: () => false,
    delete: () => false,
    read: ({ req }) => Boolean(req.user),
    update: () => false,
  },
  admin: {
    defaultColumns: ['cve', 'cvssSeverity', 'cvssScore', 'knownExploited', 'modified'],
    description:
      'Downloaded NVD, CSAF, CISA KEV, and ICS Advisory Project entries used for passive asset matching.',
    group: 'Vulnerabilities',
    hidden: true,
    listSearchableFields: ['cve', 'description', 'icsAdvisory'],
    useAsTitle: 'cve',
  },
  defaultSort: '-modified',
  disableBulkDelete: true,
  disableBulkEdit: true,
  fields: [
    { name: 'cve', type: 'text', index: true, label: 'CVE', required: true, unique: true },
    { name: 'description', type: 'textarea' },
    { name: 'cvssScore', type: 'number', label: 'CVSS score' },
    { name: 'cvssSeverity', type: 'text', index: true, label: 'CVSS severity' },
    { name: 'status', type: 'text', admin: { hidden: true }, label: 'NVD status' },
    { name: 'published', type: 'date' },
    { name: 'modified', type: 'date', index: true },
    { name: 'references', type: 'json' },
    { name: 'affected', type: 'json', label: 'Affected CPE matches' },
    { name: 'csafAffected', type: 'json', admin: { hidden: true } },
    { name: 'csafNotAffected', type: 'json', admin: { hidden: true } },
    { name: 'csafNotAffectedIncomplete', type: 'checkbox', admin: { hidden: true } },
    { name: 'products', type: 'text', admin: { hidden: true }, hasMany: true, index: true },
    { name: 'csafProducts', type: 'text', admin: { hidden: true }, hasMany: true, index: true },
    {
      name: 'productTokens',
      type: 'text',
      admin: { hidden: true },
      hasMany: true,
      index: true,
      label: 'Product tokens',
    },
    {
      name: 'csafProductTokens',
      type: 'text',
      admin: { hidden: true },
      hasMany: true,
      index: true,
    },
    {
      name: 'knownExploited',
      type: 'checkbox',
      index: true,
      label: 'Known exploited (CISA KEV)',
    },
    { name: 'kevDateAdded', type: 'date', label: 'KEV date added' },
    { name: 'kevDueDate', type: 'date', label: 'KEV remediation due' },
    { name: 'kevName', type: 'text', label: 'KEV vulnerability name' },
    { name: 'kevProduct', type: 'text', label: 'KEV product' },
    { name: 'kevRequiredAction', type: 'textarea', label: 'KEV required action' },
    { name: 'kevRansomwareUse', type: 'text', label: 'KEV ransomware campaign use' },
    { name: 'kevVendor', type: 'text', label: 'KEV vendor/project' },
    {
      name: 'icsAdvisory',
      type: 'text',
      hasMany: true,
      index: true,
      label: 'CISA ICS advisory',
    },
    { name: 'icsSectors', type: 'text', hasMany: true, label: 'Critical infrastructure sectors' },
    { name: 'icsDistribution', type: 'text', label: 'ICS product distribution' },
    { name: 'icsHeadquarters', type: 'text', label: 'ICS vendor headquarters' },
  ],
  lockDocuments: false,
}

export const VulnerabilityFeeds: CollectionConfig = {
  slug: 'vulnerability-feeds',
  labels: { singular: 'Vulnerability feed', plural: 'Vulnerability feeds' },
  endpoints: [
    {
      path: '/control',
      method: 'get',
      handler: feedControl,
      custom: {
        openapi: {
          summary: 'Read vulnerability feed status',
          description:
            'Administrator-only feed control state: online enablement, automatic update settings, custom CSAF feeds, per-source status, and latest jobs.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description:
                'Feed control state {onlineEnabled,automaticUpdates,pullIntervalDays,customCsafFeeds,feeds,jobs}',
            },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    {
      path: '/refresh',
      method: 'post',
      handler: refreshFeeds,
      custom: {
        openapi: {
          summary: 'Queue an online vulnerability feed update',
          description:
            'Administrator-only. Queues the fenced vulnerability-feed-sync-v1 job on the maintenance queue (deduplicated while pending). Rejected when OTSERVER_VULNERABILITY_FEEDS=off.',
          security: [{ PayloadToken: [] }],
          responses: {
            '202': { description: 'Job queued ({jobID})' },
            '403': { description: 'Administrator access required' },
            '409': { description: 'Online feeds disabled by OTSERVER_VULNERABILITY_FEEDS=off' },
          },
        },
      },
    },
    {
      path: '/stop',
      method: 'post',
      handler: stopFeeds,
      custom: {
        openapi: {
          summary: 'Stop active vulnerability feed work',
          description:
            'Administrator-only. Cancels pending feed jobs and marks queued or running sources cancelled; already imported records are preserved. Cancellation is not a source failure.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': { description: 'Counts cancelled ({jobs:n,sources:m})' },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    {
      path: '/offline/check',
      method: 'post',
      handler: checkOffline,
      custom: {
        openapi: {
          summary: 'Check uploaded offline feed files',
          description:
            'Administrator-only. Reports coverage of a staged offline selection: present, missing, invalid, and already-imported files.',
          security: [{ PayloadToken: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['batchID'],
                  properties: { batchID: { type: 'string', format: 'uuid' } },
                },
              },
            },
          },
          responses: {
            '200': { description: 'Selection coverage report' },
            '400': { description: 'Invalid batchID or selection errors' },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    {
      path: '/offline/import',
      method: 'post',
      handler: importOffline,
      custom: {
        openapi: {
          summary: 'Import uploaded offline feed files',
          description:
            'Administrator-only. Queues an offline import of the staged selection; missing or invalid files are skipped and reported, valid files are imported. Requires at least one usable file.',
          security: [{ PayloadToken: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['batchID'],
                  properties: { batchID: { type: 'string', format: 'uuid' } },
                },
              },
            },
          },
          responses: {
            '202': { description: 'Job queued ({jobID})' },
            '400': { description: 'Invalid batchID or no usable file' },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
  ],
  access: {
    create: () => false,
    delete: () => false,
    read: adminOnly,
    update: () => false,
  },
  admin: {
    components: { beforeList: ['@/components/VulnerabilityFeedActions'] },
    defaultColumns: ['source', 'status', 'lastSyncedAt', 'documentCount', 'error'],
    description:
      'Update the local vulnerability catalogs online or import original files transferred from a connected computer.',
    group: 'Settings',
    hidden: hideFromNonAdmins,
    useAsTitle: 'source',
  },
  defaultSort: 'source',
  disableBulkDelete: true,
  disableBulkEdit: true,
  fields: [
    { name: 'source', type: 'text', index: true, required: true, unique: true },
    {
      name: 'status',
      type: 'select',
      defaultValue: 'idle',
      index: true,
      options: ['idle', 'queued', 'running', 'ready', 'partial', 'failed', 'cancelled'],
      required: true,
    },
    { name: 'lastSyncedAt', type: 'date', label: 'Last synchronized' },
    { name: 'documentCount', type: 'number', label: 'Stored vulnerabilities' },
    { name: 'catalogVersion', type: 'text', label: 'Catalog version' },
    { name: 'dateReleased', type: 'date', label: 'Catalog released' },
    { name: 'error', type: 'textarea' },
    {
      name: 'progress',
      type: 'textarea',
      admin: { readOnly: true },
      label: 'Import log',
    },
    { name: 'state', type: 'json', admin: { hidden: true } },
    { name: 'jobID', type: 'text', admin: { readOnly: true } },
    {
      name: 'lastImportMethod',
      type: 'select',
      options: ['online', 'offline'],
      admin: { readOnly: true },
    },
    { name: 'operationRevision', type: 'number', admin: { hidden: true } },
  ],
  lockDocuments: false,
}
