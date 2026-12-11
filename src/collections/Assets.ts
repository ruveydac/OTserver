import { normalizeMAC, validateIPAddress, validateMACAddress } from '../domain/network'
export { normalizeMAC, validateIPAddress, validateMACAddress } from '../domain/network'

import type { CollectionBeforeChangeHook, CollectionConfig } from 'payload'

import {
  canCreateSiteDocument,
  canReadSiteDocuments,
  canWriteSiteDocuments,
  enforceWritableSite,
  filterWritableSites,
} from '../access/authorization'
import { applyAssetSearch } from '../search/assetLucene'
import { trackHumanAssetChanges } from '../importers/assetQuality'
import { assignDefaultAssetClass } from './AssetClasses'
import { exportAssetsCSV } from './AssetExport'
import { sanitizeCustomFieldValues } from './AssetFields'
import { assignVulnerabilityCount } from '../vulnerabilities/match'
import { randomUUID } from 'node:crypto'
import { protectAssetIdentity, syncManualEndpoint } from '../identity/relationships'
import { identityAction, migrateIdentity } from '../identity/actions'
import { releaseDeletedAssetBindings } from '../identity/deletion'
import { purdueLevels } from '../domain/purdue'
import { vulnerabilityReviewAction } from '../vulnerabilities/reviews'
import { assetVulnerabilitiesEndpoint } from '../vulnerabilities/read'
import { matchAssetMetadata } from '../metadata/runtime'
import { assignAssetTagsBeforeChange } from '../tags/assign'
import { bulkManualAssetTags } from '../tags/actions'
import { inventoryFields } from './inventoryFields'
import { exportInventoryCSV } from './InventoryExport'
import { exportVulnerabilitiesCSV } from './VulnerabilityExport'
import {
  exportVulnerabilityAuditCSV,
  exportVulnerabilityManagementCSV,
} from './VulnerabilityReports'
import { confirmAssetClass } from './confirmAssetClass'
import { saveInventoryReview } from './saveInventoryReview'

import { userSuppliedAssetFields } from '../domain/assetFields'
export { userSuppliedAssetFields } from '../domain/assetFields'

const recordHumanChanges: CollectionBeforeChangeHook = ({ context, data, originalDoc, req }) => {
  if (
    context.assetImport ||
    context.assetClassMigration ||
    context.assetClassReclassification ||
    context.assetTagReclassification ||
    context.vulnerabilityCountSync ||
    context.networkProjection ||
    context.identityAction
  )
    return data

  const tracked = trackHumanAssetChanges(data, originalDoc)
  if (context.assetClassConfirmation || req.context.assetClassConfirmation) {
    const provenance =
      originalDoc?.fieldProvenance &&
      typeof originalDoc.fieldProvenance === 'object' &&
      !Array.isArray(originalDoc.fieldProvenance)
        ? { ...(originalDoc.fieldProvenance as Record<string, unknown>) }
        : {}
    tracked.fieldProvenance = {
      ...provenance,
      assetClass: { quality: 'human', source: 'human' },
    }
  }
  const ruleAssignment = context.assetClassRuleAssignment || req.context.assetClassRuleAssignment
  const defaultAssignment =
    context.assetClassDefaultAssignment || req.context.assetClassDefaultAssignment
  if (ruleAssignment || defaultAssignment) {
    const fieldProvenance =
      tracked.fieldProvenance &&
      typeof tracked.fieldProvenance === 'object' &&
      !Array.isArray(tracked.fieldProvenance)
        ? { ...(tracked.fieldProvenance as Record<string, unknown>) }
        : {}
    fieldProvenance.assetClass = ruleAssignment
      ? {
          quality: 'medium',
          source:
            context.assetClassRuleSource || req.context.assetClassRuleSource || 'asset-class-rule',
        }
      : { quality: 'low', source: 'default' }
    tracked.fieldProvenance = fieldProvenance
  }
  return tracked
}

export const Assets: CollectionConfig = {
  slug: 'assets',
  labels: { singular: 'Asset', plural: 'Assets' },
  trash: true,
  access: {
    create: canCreateSiteDocument,
    delete: canWriteSiteDocuments,
    read: canReadSiteDocuments,
    update: canWriteSiteDocuments,
  },
  admin: {
    components: {
      beforeListTable: ['@/components/AssetListInteractions'],
      views: {
        edit: {
          default: { Component: '@/components/AssetView' },
          edit: { Component: '@payloadcms/ui#DefaultEditView', path: '/edit' },
          vulnerabilities: {
            Component: '@/components/AssetVulnerabilitiesView',
            path: '/vulnerabilities',
          },
        },
      },
    },
    defaultColumns: [
      'name',
      'site',
      'status',
      'ipAddress',
      'macAddress',
      'assetClass',
      'potentialVulnerabilityCount',
    ],
    description: 'Industrial devices, network endpoints, and control-system equipment.',
    group: 'OT inventory',
    listSearchableFields: [],
    useAsTitle: 'name',
  },
  defaultSort: 'name',
  endpoints: [
    {
      handler: confirmAssetClass,
      method: 'post',
      path: '/:id/confirm-class',
      custom: {
        openapi: {
          summary: 'Confirm asset class manually',
          description:
            'Marks the current asset class as a human-confirmed choice. Requires a non-scanner user with site write access; the updatedAt query parameter is required for optimistic concurrency.',
          security: [{ PayloadToken: [] }],
          parameters: [
            { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
            {
              name: 'updatedAt',
              in: 'query',
              required: true,
              schema: { type: 'string', format: 'date-time' },
              description: 'The updatedAt value read with the asset',
            },
          ],
          responses: {
            '200': { description: 'Class confirmed ({confirmed:true})' },
            '400': { description: 'Missing updatedAt or no class assigned' },
            '403': { description: 'Scanner principal or no site write access' },
            '409': { description: 'Stale updatedAt (asset changed since read)' },
          },
        },
      },
    },
    {
      handler: saveInventoryReview('assets'),
      method: 'post',
      path: '/:id/inventory-review',
      custom: {
        openapi: {
          summary: 'Save inventory review corrections',
          description:
            'Saves reviewed inventory field values for one asset. Requires site write access; createRule additionally requires administrator access. JSON body up to 512 KiB.',
          security: [{ PayloadToken: [] }],
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['updatedAt', 'changes'],
                  properties: {
                    updatedAt: { type: 'string', format: 'date-time' },
                    changes: {
                      type: 'object',
                      description: 'Allowlisted inventory fields with reviewed values',
                    },
                    criticality: { type: ['string', 'null'], description: 'Manual tag ID or null' },
                    createRule: {
                      type: 'boolean',
                      description: 'Admin only; must be true if sent',
                    },
                  },
                },
              },
            },
          },
          responses: {
            '200': { description: 'Review saved ({saved:true})' },
            '400': { description: 'Invalid fields or rule values' },
            '403': {
              description: 'Scanner principal, no site write access, or non-admin createRule',
            },
            '409': { description: 'Stale updatedAt' },
            '413': { description: 'Body larger than 512 KiB' },
            '415': { description: 'Content-Type is not application/json' },
          },
        },
      },
    },
    {
      handler: identityAction,
      method: 'post',
      path: '/:id/identity',
      custom: {
        openapi: {
          summary: 'Perform a hardware identity action',
          description:
            'Merge, split, replace, retire, restore, transfer, or close an endpoint on a physical asset. Requires write access to the source site and, for transfer, the destination site. Identity relationships stay within one site.',
          security: [{ PayloadToken: [] }],
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['action', 'reason'],
                  properties: {
                    action: {
                      type: 'string',
                      enum: [
                        'merge',
                        'split',
                        'replace',
                        'retire',
                        'restore',
                        'transfer',
                        'close-endpoint',
                      ],
                    },
                    reason: { type: 'string', maxLength: 2000 },
                    target: { type: 'string', description: 'Target asset ID (merge/replace)' },
                    site: { type: 'string', description: 'Destination site ID (transfer)' },
                    endpoints: { type: 'array', description: 'Endpoint IDs (split)' },
                    identifiers: { type: 'array', description: 'Identifier IDs (split)' },
                    endpoint: { type: 'string', description: 'Endpoint ID (close-endpoint)' },
                    name: { type: 'string' },
                  },
                },
              },
            },
          },
          responses: {
            '200': { description: 'Action applied ({asset,target,action})' },
            '400': { description: 'Invalid action, same-site violation, or missing fields' },
            '401': { description: 'Authentication required' },
            '403': { description: 'No write access to source or destination site' },
            '409': {
              description: 'Serial or vulnerability-review conflict, installed modules on transfer',
            },
          },
        },
      },
    },
    {
      handler: vulnerabilityReviewAction,
      method: 'post',
      path: '/:id/vulnerability-review',
      custom: {
        openapi: {
          summary: 'Record a vulnerability review decision',
          description:
            'Confirms, dismisses, resolves, or reopens one CVE finding, or creates a draft change from a confirmed finding. Requires a users-collection principal (never a scanner) with site write access, the current revision, and a rationale. Decisions are stored per asset and canonical CVE and are never auto-dismissed.',
          security: [{ PayloadToken: [] }],
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['action', 'cve', 'revision'],
                  properties: {
                    action: {
                      type: 'string',
                      enum: ['confirm', 'dismiss', 'resolve', 'reopen', 'create-change'],
                    },
                    cve: { type: 'string', description: 'Canonical CVE ID' },
                    revision: { type: 'integer', minimum: 0 },
                    rationale: { type: 'string', maxLength: 4000 },
                    disposition: {
                      type: 'string',
                      enum: ['false-positive', 'not-applicable'],
                      description: 'Dismiss only',
                    },
                  },
                },
              },
            },
          },
          responses: {
            '200': { description: 'Saved review object' },
            '400': { description: 'Invalid action, CVE, revision, or fields' },
            '401': { description: 'Authentication required' },
            '403': {
              description: 'Scanner principal, no site write access, or change prerequisites unmet',
            },
            '409': { description: 'Stale revision, illegal transition, or merged asset' },
          },
        },
      },
    },
    {
      handler: assetVulnerabilitiesEndpoint,
      method: 'get',
      path: '/:id/vulnerabilities',
      custom: {
        openapi: {
          summary: 'Read asset vulnerability findings',
          description:
            'Returns open and potential findings and resolved history for an accessible asset and its active installed modules. Dismissed findings are excluded. Passive catalog evidence, not a device test.',
          security: [{ PayloadToken: [] }],
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          responses: {
            '200': {
              description: 'Open findings, potential matches, and resolved history',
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
                      potential: { type: 'array', items: { type: 'object' } },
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
            '401': { description: 'Authentication required (users principal, not a scanner)' },
            '404': { description: 'Asset not found or not accessible' },
          },
        },
      },
    },
    {
      handler: bulkManualAssetTags,
      method: 'post',
      path: '/bulk-tags',
      custom: {
        openapi: {
          summary: 'Bulk add or remove manual tags',
          description:
            'Adds or removes manual tags on up to 200 assets in one transaction. Requires a non-scanner user with write access to every asset site. JSON body up to 128 KiB.',
          security: [{ PayloadToken: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['assetIDs', 'tagIDs', 'action'],
                  properties: {
                    assetIDs: {
                      type: 'array',
                      minItems: 1,
                      maxItems: 200,
                      items: { type: 'string' },
                    },
                    tagIDs: {
                      type: 'array',
                      minItems: 1,
                      maxItems: 100,
                      items: { type: 'string' },
                    },
                    action: { type: 'string', enum: ['add', 'remove'] },
                  },
                },
              },
            },
          },
          responses: {
            '200': { description: 'Updated ({updated:n})' },
            '400': { description: 'Invalid, empty, or duplicate ID lists or action' },
            '403': { description: 'Scanner principal or missing write access to an asset site' },
            '413': { description: 'Body larger than 128 KiB' },
            '415': { description: 'Content-Type is not application/json' },
          },
        },
      },
    },
    {
      handler: migrateIdentity,
      method: 'post',
      path: '/migrate-identity',
      custom: {
        openapi: {
          summary: 'Run the legacy identity migration page',
          description:
            'Administrator-only resumable migration of legacy asset identity data, 100 assets per page. Without apply:true the response is a dry run.',
          security: [{ PayloadToken: [] }],
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    page: { type: 'integer', minimum: 1 },
                    apply: {
                      type: 'boolean',
                      description: 'Must be true to write; omitted is a dry run',
                    },
                  },
                },
              },
            },
          },
          responses: {
            '200': {
              description:
                'Dry-run page ({dryRun,page,totalDocs,hasNextPage,assets}) or applied page ({page,migrated,hasNextPage})',
            },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    {
      handler: exportAssetsCSV,
      method: 'get',
      path: '/export-csv',
      custom: {
        openapi: {
          summary: 'Export assets as CSV (diagnostic)',
          description:
            'Streams the schema-dependent diagnostic asset CSV for assets readable in your sites. Accepts Payload where[...] query parameters.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description: 'text/csv download (assets-diagnostic-<date>.csv)',
              content: { 'text/csv': { schema: { type: 'string', format: 'binary' } } },
            },
          },
        },
      },
    },
    {
      handler: exportInventoryCSV,
      method: 'get',
      path: '/export-inventory-csv',
      custom: {
        openapi: {
          summary: 'Export CISA inventory as CSV',
          description:
            'Streams the CISA inventory CSV (42 columns) for accessible active assets and, with includeVirtual=true, virtual systems. Accepts Payload where[...] query parameters; includeVirtual cannot be combined with search.',
          security: [{ PayloadToken: [] }],
          parameters: [
            {
              name: 'includeVirtual',
              in: 'query',
              schema: { type: 'string', enum: ['true'] },
              description: 'Include virtual systems',
            },
          ],
          responses: {
            '200': {
              description: 'text/csv download (inventory-cisa.csv)',
              content: { 'text/csv': { schema: { type: 'string', format: 'binary' } } },
            },
            '400': { description: 'includeVirtual combined with search' },
          },
        },
      },
    },
    {
      handler: exportVulnerabilitiesCSV,
      method: 'get',
      path: '/export-vulnerabilities-csv',
      custom: {
        openapi: {
          summary: 'Export asset vulnerabilities as CSV',
          description:
            'Per-finding CSV with catalog fields, match and review evidence, KEV action and due date, advisory URLs, and linked change. Requires a users principal with site read access.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description: 'text/csv download (asset-vulnerabilities-<date>.csv)',
              content: { 'text/csv': { schema: { type: 'string', format: 'binary' } } },
            },
            '403': { description: 'Scanner principal or no site read access' },
            '500': { description: 'Report URL unavailable' },
          },
        },
      },
    },
    {
      handler: exportVulnerabilityManagementCSV,
      method: 'get',
      path: '/export-vulnerability-management-csv',
      custom: {
        openapi: {
          summary: 'Export vulnerability management report as CSV',
          description:
            'Findings grouped by CVE, matched vendor/product, and affected-version criteria with current decision counts. Requires a users principal with site read access.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description: 'text/csv download (vulnerability-management-<date>.csv)',
              content: { 'text/csv': { schema: { type: 'string', format: 'binary' } } },
            },
            '403': { description: 'Scanner principal or no site read access' },
            '413': { description: 'At least 10,000 groups' },
          },
        },
      },
    },
    {
      handler: exportVulnerabilityAuditCSV,
      method: 'get',
      path: '/export-vulnerability-audit-csv',
      custom: {
        openapi: {
          summary: 'Export vulnerability audit timeline as CSV',
          description:
            'Immutable site-scoped review decision timeline (confirm, dismiss, resolve, reopen, create-change) with linked change IDs. Requires a users principal with site read access.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description: 'text/csv download (vulnerability-audit-<date>.csv)',
              content: { 'text/csv': { schema: { type: 'string', format: 'binary' } } },
            },
            '403': { description: 'Scanner principal or no site read access' },
          },
        },
      },
    },
  ],
  fields: [
    {
      name: 'identityRevision',
      type: 'number',
      defaultValue: 0,
      admin: { hidden: true, disableListFilter: true },
      access: { create: () => false, update: () => false },
    },
    {
      name: 'uuid',
      type: 'text',
      unique: true,
      index: true,
      defaultValue: randomUUID,
      access: { create: () => false, update: () => false },
      admin: { readOnly: true },
    },
    {
      name: 'physicalKind',
      type: 'select',
      defaultValue: 'unknown',
      options: ['unknown', 'device', 'chassis', 'module'],
    },
    { name: 'catalogNumber', type: 'text', label: 'Catalog / part number' },
    { name: 'partNumber', type: 'text', label: 'Reported part number' },
    { name: 'orderNumber', type: 'text', label: 'Reported order number' },
    { name: 'productFamily', type: 'text', label: 'Reported product family' },
    { name: 'softwareVersion', type: 'text', label: 'Reported software version' },
    { name: 'versionComponent', type: 'text', label: 'Reported version component' },
    {
      name: 'metadataMatch',
      type: 'json',
      label: 'Catalog match evidence',
      access: { create: () => false, update: () => false },
      admin: { readOnly: true, disableListFilter: true },
    },
    {
      name: 'slotCapacity',
      type: 'number',
      min: 0,
      max: 65536,
      admin: { disableListFilter: true },
    },
    {
      name: 'lifecycle',
      type: 'select',
      defaultValue: 'active',
      options: ['active', 'retired', 'replaced', 'merged'],
      index: true,
      admin: { readOnly: true, position: 'sidebar' },
    },
    {
      name: 'baselined',
      type: 'checkbox',
      defaultValue: false,
      admin: { disableListFilter: true, position: 'sidebar' },
    },
    {
      name: 'mergedInto',
      type: 'relationship',
      relationTo: 'assets',
      admin: { disableListFilter: true, readOnly: true },
    },
    {
      name: 'replacedBy',
      type: 'relationship',
      relationTo: 'assets',
      admin: { disableListFilter: true, readOnly: true },
    },
    {
      name: 'networkAddresses',
      type: 'array',
      admin: { disableListFilter: true, hidden: true },
      fields: [{ name: 'address', type: 'text', index: true, required: true }],
    },
    {
      name: 'networkMACs',
      type: 'array',
      admin: { disableListFilter: true, hidden: true },
      fields: [{ name: 'address', type: 'text', index: true, required: true }],
    },
    {
      name: 'name',
      type: 'text',
      required: true,
    },
    {
      name: 'description',
      type: 'textarea',
    },
    {
      name: 'site',
      type: 'relationship',
      admin: { description: 'The site or hierarchy node this asset belongs to.' },
      filterOptions: filterWritableSites,
      index: true,
      relationTo: 'sites',
      required: true,
    },
    {
      name: 'purdueLevels',
      label: 'Purdue levels',
      type: 'select',
      hasMany: true,
      options: purdueLevels,
      index: true,
      admin: {
        description:
          'Classify the deployed functions using the Purdue cybersecurity convention. Leave empty for unclassified. Levels are independent of location and do not establish security zones; the industrial DMZ is not a functional level.',
      },
    },
    {
      type: 'row',
      fields: [
        {
          name: 'assetClass',
          type: 'relationship',
          admin: { width: '33.33%' },
          index: true,
          label: 'Asset class',
          relationTo: 'asset-classes',
          required: true,
        },
        ...userSuppliedAssetFields.map(({ label, name, placeholder }) => ({
          name,
          type: 'text' as const,
          admin: {
            placeholder,
            width: '33.33%',
            ...(name === 'assetOwner'
              ? { components: { Field: '@/components/AssetOwnerField' } }
              : {}),
          },
          label,
        })),
      ],
    },
    {
      name: 'manualTags',
      type: 'relationship',
      relationTo: 'tags',
      hasMany: true,
      index: true,
      label: 'Manual tags',
      filterOptions: { manual: { equals: true } },
      admin: {
        description: 'People can assign and remove these tags. Automatic tags are rule-managed.',
      },
    },
    {
      name: 'automaticTags',
      type: 'relationship',
      relationTo: 'tags',
      hasMany: true,
      access: { create: () => false, update: () => false },
      admin: { hidden: true, readOnly: true },
    },
    {
      name: 'tags',
      type: 'relationship',
      relationTo: 'tags',
      hasMany: true,
      access: { create: () => false, update: () => false },
      admin: { hidden: true, readOnly: true },
    },
    {
      name: 'tagNames',
      type: 'text',
      hasMany: true,
      index: true,
      access: { create: () => false, update: () => false },
      admin: { hidden: true, disableListFilter: true, readOnly: true },
    },
    {
      name: 'customFields',
      type: 'json',
      admin: {
        components: { Field: '@/components/CustomAssetFields' },
        disableListFilter: true,
      },
      label: 'Custom fields',
    },
    {
      name: 'fieldProvenance',
      type: 'json',
      admin: { disableListFilter: true, hidden: true },
    },
    {
      name: 'assetType',
      type: 'text',
      admin: { disableListFilter: true, hidden: true },
      label: 'Legacy asset type',
    },
    {
      type: 'row',
      fields: [
        {
          name: 'ipAddress',
          type: 'text',
          admin: {
            placeholder: '192.168.10.42',
            width: '50%',
          },
          hooks: {
            beforeValidate: [({ value }) => value?.trim()],
          },
          index: true,
          label: 'IP address',
          validate: validateIPAddress,
        },
        {
          name: 'macAddress',
          type: 'text',
          admin: {
            placeholder: '00:1A:2B:3C:4D:5E',
            width: '50%',
          },
          hooks: {
            beforeValidate: [({ value }) => (value ? normalizeMAC(value) : value)],
          },
          index: true,
          label: 'MAC address',
          validate: validateMACAddress,
        },
      ],
    },
    {
      type: 'row',
      fields: [
        {
          name: 'networkMask',
          type: 'text',
          admin: { width: '50%' },
          label: 'Network mask',
          validate: validateIPAddress,
        },
        {
          name: 'gatewayAddress',
          type: 'text',
          admin: { width: '50%' },
          label: 'Gateway address',
          validate: validateIPAddress,
        },
      ],
    },
    {
      type: 'row',
      fields: [
        {
          name: 'vendor',
          type: 'text',
          admin: { width: '33.33%' },
        },
        {
          name: 'model',
          type: 'text',
          admin: { width: '33.33%' },
        },
        {
          name: 'serialNumber',
          type: 'text',
          admin: { width: '33.33%' },
          label: 'Serial number',
        },
      ],
    },
    {
      name: 'operatingSystem',
      type: 'text',
      label: 'Operating system',
    },
    {
      name: 'osAccuracy',
      type: 'number',
      admin: { description: 'Confidence reported by the discovery source, from 0 to 100.' },
      label: 'OS detection confidence (%)',
      max: 100,
      min: 0,
    },
    {
      name: 'firmwareVersion',
      type: 'text',
      admin: { position: 'sidebar' },
      label: 'Firmware version',
    },
    {
      name: 'hardwareVersion',
      type: 'text',
      admin: { position: 'sidebar' },
      label: 'Hardware version',
    },
    {
      name: 'protocols',
      type: 'select',
      hasMany: true,
      options: [
        { label: 'BACnet', value: 'bacnet' },
        { label: 'Beckhoff ADS', value: 'beckhoff-ads' },
        { label: 'CDP', value: 'cdp' },
        { label: 'DNP3', value: 'dnp3' },
        { label: 'EtherNet/IP', value: 'ethernet-ip' },
        { label: 'HTTP', value: 'http' },
        { label: 'HTTPS', value: 'https' },
        { label: 'IEC 61850', value: 'iec61850' },
        { label: 'LLDP', value: 'lldp' },
        { label: 'Modbus TCP', value: 'modbus-tcp' },
        { label: 'NetBIOS', value: 'netbios' },
        { label: 'Niagara Fox', value: 'niagara-fox' },
        { label: 'Omron FINS', value: 'omron-fins' },
        { label: 'PROFINET', value: 'profinet' },
        { label: 'PROFINET PNIO', value: 'profinet-pnio' },
        { label: 'OPC UA', value: 'opc-ua' },
        { label: 'Self-report', value: 'self-report' },
        { label: 'SMB', value: 'smb' },
        { label: 'S7', value: 's7' },
        { label: 'Other', value: 'other' },
      ],
    },
    {
      name: 'status',
      type: 'select',
      admin: { position: 'sidebar' },
      defaultValue: 'unknown',
      index: true,
      options: [
        { label: 'Online', value: 'online' },
        { label: 'Offline', value: 'offline' },
        { label: 'Maintenance', value: 'maintenance' },
        { label: 'Unknown', value: 'unknown' },
      ],
      required: true,
    },
    {
      name: 'vulnerabilityCount',
      type: 'number',
      access: {
        create: () => false,
        update: () => false,
      },
      admin: {
        description:
          'Current unconfirmed matches and confirmed unresolved vulnerability findings. Dismissed and resolved findings are excluded.',
        position: 'sidebar',
        readOnly: true,
      },
      index: true,
      label: 'Open vulnerability findings',
    },
    {
      name: 'potentialVulnerabilityCount',
      type: 'number',
      access: {
        create: () => false,
        update: () => false,
      },
      admin: {
        description:
          'Unreviewed catalog matches on this asset, including unconfirmed open findings and uncertain potential matches. Unconfirmed findings appear in both columns until reviewed.',
        position: 'sidebar',
        readOnly: true,
      },
      index: true,
      label: 'Potential vulnerability matches',
    },
    {
      name: 'lastSeen',
      type: 'date',
      admin: {
        date: { pickerAppearance: 'dayAndTime' },
        position: 'sidebar',
      },
      label: 'Last seen',
      index: true,
    },
    {
      name: 'importSource',
      type: 'text',
      admin: { position: 'sidebar' },
      label: 'Import source',
    },
    {
      name: 'sourceVersion',
      type: 'text',
      admin: { position: 'sidebar' },
      label: 'Source version',
    },
    {
      name: 'lastImportedAt',
      type: 'date',
      admin: {
        date: { pickerAppearance: 'dayAndTime' },
        position: 'sidebar',
      },
      label: 'Last imported',
    },
    {
      name: 'notes',
      type: 'textarea',
    },
    ...inventoryFields,
  ],
  hooks: {
    beforeValidate: [assignDefaultAssetClass],
    // Provenance is recorded first; derived counts and tags never become human field evidence.
    beforeChange: [
      enforceWritableSite,
      protectAssetIdentity,
      sanitizeCustomFieldValues,
      recordHumanChanges,
      async ({ data, originalDoc, req }) => ({
        ...data,
        metadataMatch: await matchAssetMetadata(req.payload, { ...originalDoc, ...data }, req),
      }),
      assignVulnerabilityCount,
      assignAssetTagsBeforeChange,
    ],
    beforeOperation: [applyAssetSearch],
    afterChange: [syncManualEndpoint],
    afterDelete: [releaseDeletedAssetBindings],
  },
  indexes: [
    { fields: ['site', 'status'] },
    { fields: ['site', 'assetClass'] },
    { fields: ['site', 'purdueLevels'] },
  ],
}
