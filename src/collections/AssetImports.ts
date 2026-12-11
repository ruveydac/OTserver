import {
  APIError,
  FileUploadError,
  type CollectionConfig,
  type CollectionAfterErrorHook,
  type CollectionBeforeValidateHook,
  type CollectionAfterChangeHook,
  type CollectionBeforeChangeHook,
  type CollectionBeforeOperationHook,
  type PayloadRequest,
} from 'payload'
import { isDeepStrictEqual } from 'node:util'
import {
  canCreateOtterImport,
  canReadOtterImports,
  canWriteSiteDocuments,
  enforceWritableSite,
  relationshipID,
} from '../access/authorization'
import { userSuppliedAssetFields } from '../domain/assetFields'
import { sanitizeCustomFieldValues } from './AssetFields'
import { importSources } from '../importers/sources'
import { processImport } from '../application/processImport'
import {
  fileDigest,
  queueImport,
  queuedImportsEnabled,
  requireSiteWriter,
  retryImport,
} from '../application/queuedImports'
import { assertCurrentOtterRunLease } from '../otter/runLease'
import { assertSiteAllowsImports, filterImportSites } from '../application/importSites'
export { getAssetOverrides } from '../application/processImport'

const MAX_DIAGNOSTICS_LENGTH = 4_000_000

const normalizeLegacyOtterSource: CollectionBeforeValidateHook = ({ data }) => {
  if (data?.source === 'otserver-scanner') data.source = 'otserver-otter'
  return data
}
const bindOtterUpload: CollectionBeforeValidateHook = ({ data, operation, req }) => {
  const scannerID =
    typeof req.context.otterScannerID === 'string' ? req.context.otterScannerID : undefined
  if (!scannerID || req.context.importWrite || !data) return data
  if (operation !== 'create')
    throw new APIError('Otter uploads cannot modify existing imports.', 403)
  const siteID = String(req.context.otterScannerSiteID || '')
  const requestedSite = relationshipID(data.site)
  if (!siteID || (requestedSite && String(requestedSite) !== siteID))
    throw new APIError('Otter uploads are restricted to the scanner’s bound site.', 403)
  data.site = siteID
  data.source = 'otserver-otter'
  return data
}
const runImport: CollectionAfterChangeHook = async ({ context, doc, req, operation }) => {
  if (context.skipAssetImport || !req.file) return doc
  if (doc.executionMode === 'queued') return operation === 'create' ? queueImport(doc, req) : doc
  return processImport({ doc, data: req.file.data, req })
}

const logUploadFailure: CollectionAfterErrorHook = ({ error, req }) => {
  const code = (error as NodeJS.ErrnoException).code
  if (
    !(error instanceof FileUploadError) &&
    !['EDQUOT', 'EACCES', 'EIO', 'ENOSPC', 'EROFS'].includes(code || '')
  )
    return
  req.payload.logger.error({
    event: 'asset-import.upload.failed',
    fileName: req.file?.name,
    fileSize: req.file?.size,
    method: req.method,
    requestPath: req.pathname,
    err: error,
  })
}

const managed = [
  'status',
  'jobID',
  'submittedBy',
  'executorType',
  'executorID',
  'retriedBy',
  'fileDigest',
  'processingInput',
  'queuedAt',
  'startedAt',
  'completedAt',
  'attemptCount',
  'error',
  'appliedKey',
  'duplicateOf',
  'createdAssets',
  'updatedAssets',
  'skippedAssets',
  'projectName',
  'topologyName',
  'warnings',
  'scanMetadata',
  'unresolved',
  'scanner',
  'otterRun',
  'fileRemovedAt',
]
const immutable = [
  'executionMode',
  'site',
  'source',
  'assetOverrides',
  'customFieldOverrides',
  'sourceVersion',
  'scanner',
  'otterRun',
  'filename',
]
const internalFieldAccess = { create: () => false, read: () => false, update: () => false }
const fileRemovedAtAccess = {
  create: () => false,
  read: () => false,
  update: ({ req }: { req: PayloadRequest }) => req.context.assetImportFileReplacement === true,
}
const protectProcessing: CollectionBeforeChangeHook = async ({
  data,
  originalDoc,
  operation,
  req,
  context,
}) => {
  if (context.importWrite) return data
  const scannerID =
    typeof req.context.otterScannerID === 'string' ? req.context.otterScannerID : undefined
  if (operation === 'update') {
    if (scannerID) throw new APIError('Otter uploads cannot modify existing imports.', 403)
    for (const field of managed)
      if (Object.hasOwn(data, field) && !isDeepStrictEqual(data[field], originalDoc?.[field]))
        throw new APIError('Processing state is managed by the server.', 400)
    if (originalDoc?.executionMode === 'queued') {
      for (const field of immutable)
        if (Object.hasOwn(data, field) && !isDeepStrictEqual(data[field], originalDoc[field]))
          throw new APIError('Queued processing inputs are immutable.', 409)
    } else if (data.executionMode === 'queued')
      throw new APIError('Select queued mode when creating the upload.', 400)
    if (req.file) data.fileRemovedAt = null
    return data
  }
  // Discard caller-supplied processing state, including through generic REST/GraphQL APIs.
  const scannerRunID = scannerID ? relationshipID(data.otterRun) : undefined
  for (const field of managed) delete data[field]
  if (scannerID) {
    const siteID = String(req.context.otterScannerSiteID || '')
    if (!siteID || (Object.hasOwn(data, 'site') && String(relationshipID(data.site)) !== siteID))
      throw new APIError('Otter uploads are restricted to the scanner’s bound site.', 403)
    data.site = siteID
    data.source = 'otserver-otter'
    data.scanner = scannerID
    delete data.assetOverrides
    delete data.customFieldOverrides
    const runID = scannerRunID
    const scanner = await req.payload.findByID({
      collection: 'otter-scanners',
      id: scannerID,
      depth: 0,
      overrideAccess: true,
      req,
    })
    if (runID) {
      const run = await req.payload.findByID({
        collection: 'otter-runs',
        depth: 0,
        id: String(runID),
        overrideAccess: true,
        req,
      })
      if (
        String(relationshipID(run.scanner)) !== scannerID ||
        String(relationshipID(run.site)) !== siteID ||
        !['assigned', 'running'].includes(run.status)
      )
        throw new APIError(
          'The scan run does not belong to this scanner or is no longer active.',
          409,
        )
      assertCurrentOtterRunLease(run, scanner, new Date())
      data.otterRun = String(runID)
      const snapshot = run.importOverridesSnapshot
      if (snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot)) {
        data.assetOverrides = snapshot.assetOverrides || {}
        data.customFieldOverrides = snapshot.customFieldOverrides || {}
      }
    } else {
      delete data.otterRun
    }
    const site = await req.payload.findByID({
      collection: 'sites',
      id: siteID,
      depth: 0,
      overrideAccess: true,
      req,
    })
    data.name = `Otter — ${scanner.name} — ${site.path || site.name} — ${new Date().toISOString()}`
    req.context.otterImportAuthorized = true
  }
  if (!data.name) data.name = data.filename || req.file?.name
  data.status = 'pending'
  data.attemptCount = 0
  if (data.executionMode === 'queued') {
    if (!(await queuedImportsEnabled(req.payload, req)))
      throw new APIError('Queued imports are not enabled.', 503)
    await requireSiteWriter(data.site, req)
    if (!req.file) throw new APIError('A file is required for a queued import.', 400)
    data.submittedBy = data.executorID = scannerID || String(req.user!.id)
    data.executorType = scannerID ? 'otter' : 'user'
    data.fileDigest = fileDigest(req.file.data)
    data.queuedAt = new Date().toISOString()
    data.processingInput = {
      version: 1,
      site: typeof data.site === 'object' ? data.site.id : data.site,
      source: data.source,
      assetOverrides: data.assetOverrides || {},
      customFieldOverrides: data.customFieldOverrides || {},
      sourceVersion: data.sourceVersion,
    }
  }
  return data
}

// Runs before Payload touches upload files. Hooks later in the operation are too late to protect bytes.
const protectUpload: CollectionBeforeOperationHook = async ({ args, operation, req }) => {
  if ((operation === 'update' || operation === 'delete') && !req.context.importWrite) {
    const ids = args as { id?: string; where?: import('payload').Where }
    const result = await req.payload.find({
      collection: 'asset-imports',
      depth: 0,
      limit: 1,
      overrideAccess: false,
      req,
      where: {
        and: [
          ids.id ? { id: { equals: ids.id } } : ids.where || {},
          { executionMode: { equals: 'queued' } },
          ...(operation === 'delete' ? [{ status: { in: ['pending', 'running'] } }] : []),
        ],
      },
    })
    if (result.docs.length && (operation === 'delete' || req.file))
      throw new APIError('Queued uploads cannot be replaced or deleted while active.', 409)
    if (operation === 'update' && req.file) {
      const replacementSite = relationshipID((args as { data?: { site?: unknown } }).data?.site)
      let page = 1
      for (;;) {
        const existing = await req.payload.find({
          collection: 'asset-imports',
          depth: 0,
          limit: 100,
          page,
          sort: 'id',
          overrideAccess: false,
          req,
          select: { site: true },
          where: ids.id ? { id: { equals: ids.id } } : ids.where || {},
        })
        for (const imported of existing.docs)
          await assertSiteAllowsImports(replacementSite ?? imported.site, req)
        if (!existing.hasNextPage) break
        page++
      }
      req.context.assetImportFileReplacement = true
    }
  }
  return args
}

export const AssetImports: CollectionConfig = {
  slug: 'asset-imports',
  endpoints: [
    {
      path: '/:id/retry',
      method: 'post',
      handler: retryImport,
      custom: {
        openapi: {
          summary: 'Retry a failed queued import',
          description:
            'Requeues a failed queued import without re-uploading the file. Requires write access to the import site, or the owning Otter scanner on its exact site. The site must allow imports.',
          security: [{ PayloadToken: [] }, { OtterMachine: [] }],
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          responses: {
            '200': { description: 'Retried import document ({doc}) with internal fields stripped' },
            '403': { description: 'No write access to the import site' },
            '409': { description: 'Import is not a failed queued import' },
            '503': { description: 'Queued imports are disabled' },
          },
        },
      },
    },
  ],
  indexes: [{ fields: ['executionMode', 'status', 'queuedAt'] }],
  labels: {
    plural: 'Imports',
    singular: 'Import',
  },
  access: {
    create: canCreateOtterImport,
    delete: canWriteSiteDocuments,
    read: canReadOtterImports,
    update: canWriteSiteDocuments,
  },
  admin: {
    defaultColumns: [
      'name',
      'site',
      'source',
      'sourceVersion',
      'status',
      'createdAssets',
      'updatedAssets',
      'skippedAssets',
    ],
    description: 'Import physical identity and network evidence into a selected site.',
    group: 'OT inventory',
    useAsTitle: 'name',
  },
  fields: [
    {
      name: 'name',
      type: 'text',
      admin: { readOnly: true },
      hooks: {
        afterRead: [({ value, originalDoc }) => value || originalDoc?.filename],
      },
    },
    {
      name: 'executionMode',
      type: 'select',
      defaultValue: 'sync',
      options: [
        { label: 'Synchronous', value: 'sync' },
        { label: 'Queued', value: 'queued' },
      ],
      admin: {
        description:
          'Enable queued imports under Settings > Application settings and keep a worker healthy.',
      },
    },
    {
      name: 'processingStatus',
      type: 'ui',
      admin: { components: { Field: '@/components/ImportStatus' } },
    },
    ...['jobID', 'submittedBy', 'executorType', 'executorID', 'retriedBy', 'fileDigest'].map(
      (name) => ({
        name,
        type: 'text' as const,
        access: internalFieldAccess,
        admin: { readOnly: true, hidden: true },
      }),
    ),
    {
      name: 'processingInput',
      type: 'json',
      access: internalFieldAccess,
      admin: { hidden: true },
    },
    {
      name: 'fileRemovedAt',
      type: 'date',
      access: fileRemovedAtAccess,
      admin: { hidden: true },
    },
    ...['queuedAt', 'startedAt', 'completedAt'].map((name) => ({
      name,
      type: 'date' as const,
      admin: { readOnly: true, position: 'sidebar' as const },
    })),
    {
      name: 'attemptCount',
      type: 'number',
      defaultValue: 0,
      admin: { readOnly: true, position: 'sidebar' },
    },
    {
      name: 'appliedKey',
      type: 'text',
      unique: true,
      access: { create: () => false, update: () => false },
      admin: { hidden: true },
    },
    {
      name: 'duplicateOf',
      type: 'relationship',
      relationTo: 'asset-imports',
      admin: { readOnly: true },
    },
    {
      name: 'site',
      type: 'relationship',
      admin: { description: 'Every asset in this file will be assigned to this site.' },
      filterOptions: filterImportSites('asset-imports'),
      index: true,
      relationTo: 'sites',
      required: true,
    },
    {
      name: 'scanner',
      type: 'text',
      admin: { hidden: true, readOnly: true },
      index: true,
    },
    {
      name: 'otterRun',
      type: 'text',
      admin: { hidden: true, readOnly: true },
    },
    {
      name: 'source',
      type: 'select',
      defaultValue: 'otserver-otter',
      options: importSources.map(({ label, value }) => ({ label, value })),
      required: true,
    },
    {
      name: 'importInstructions',
      type: 'ui',
      admin: { components: { Field: '@/components/ImportInstructions' } },
    },
    {
      name: 'assetOverrides',
      type: 'group',
      admin: {
        description:
          'Optional values overwrite these fields on every new or existing asset in this import.',
      },
      fields: userSuppliedAssetFields.map(({ label, name, placeholder }) => ({
        name,
        type: 'text' as const,
        admin: {
          placeholder,
          ...(name === 'assetOwner'
            ? { components: { Field: '@/components/AssetOwnerField' } }
            : {}),
        },
        label,
      })),
      label: 'Apply to imported assets',
    },
    {
      name: 'customFieldOverrides',
      type: 'json',
      admin: { components: { Field: '@/components/CustomAssetFields' } },
      label: 'Custom field overrides',
    },
    {
      name: 'sourceVersion',
      type: 'text',
      defaultValue: 'unknown',
      label: 'Source version',
      required: true,
    },
    {
      name: 'status',
      type: 'select',
      admin: { position: 'sidebar', readOnly: true },
      defaultValue: 'pending',
      options: [
        { label: 'Pending', value: 'pending' },
        { label: 'Running', value: 'running' },
        { label: 'Completed', value: 'completed' },
        { label: 'Failed', value: 'failed' },
      ],
      required: true,
    },
    {
      type: 'row',
      fields: [
        {
          name: 'createdAssets',
          type: 'number',
          admin: { readOnly: true, width: '33.33%' },
          defaultValue: 0,
          label: 'Created',
        },
        {
          name: 'updatedAssets',
          type: 'number',
          admin: { readOnly: true, width: '33.33%' },
          defaultValue: 0,
          label: 'Updated',
        },
        {
          name: 'skippedAssets',
          type: 'number',
          admin: { readOnly: true, width: '33.33%' },
          defaultValue: 0,
          label: 'Skipped',
        },
      ],
    },
    {
      name: 'projectName',
      type: 'text',
      admin: { readOnly: true },
      label: 'Project name',
    },
    {
      name: 'topologyName',
      type: 'text',
      admin: { readOnly: true },
      label: 'Topology name',
    },
    {
      name: 'warnings',
      type: 'textarea',
      admin: { readOnly: true },
      // Import diagnostics can exceed Payload's default 40,000-character text limit.
      maxLength: MAX_DIAGNOSTICS_LENGTH,
    },
    {
      name: 'scanMetadata',
      type: 'json',
      admin: { readOnly: true },
      label: 'Scan metadata',
    },
    {
      name: 'unresolved',
      type: 'json',
      admin: { readOnly: true },
      label: 'Unresolved observations',
    },
    {
      name: 'error',
      type: 'textarea',
      admin: { readOnly: true },
      maxLength: MAX_DIAGNOSTICS_LENGTH,
    },
  ],
  hooks: {
    afterError: [logUploadFailure],
    beforeOperation: [protectUpload],
    afterChange: [runImport],
    beforeValidate: [normalizeLegacyOtterSource, bindOtterUpload],
    beforeChange: [
      enforceWritableSite,
      protectProcessing,
      sanitizeCustomFieldValues,
      ({ data, context }) => {
        if (context.appliedImportKey) data.appliedKey = context.appliedImportKey
        return data
      },
      async ({ data, originalDoc, operation, req, context }) => {
        if (
          !context.importWrite &&
          (operation === 'create' ||
            req.file ||
            (Object.hasOwn(data, 'site') &&
              String(relationshipID(data.site)) !== String(relationshipID(originalDoc?.site))))
        )
          await assertSiteAllowsImports(data.site ?? originalDoc?.site, req)
        return data
      },
    ],
  },
  upload: {
    // PRONETA and Nmap are XML; parsers still enforce size and structure limits.
    allowRestrictedFileTypes: true,
    bulkUpload: false,
    mimeTypes: ['application/json', 'application/xml', 'text/json', 'text/plain', 'text/xml'],
    pasteURL: false,
    staticDir: process.env.OTSERVER_TEST_UPLOAD_DIR || 'import-files',
  },
}
