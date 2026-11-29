import type { PayloadRequest, RequiredDataFromCollectionSlug } from 'payload'
import type { Asset, AssetImport } from '../payload-types'

import { userSuppliedAssetFields } from '../domain/assetFields'
import { parseNmap } from '../importers/nmap'
import { parseOTserverOtter } from '../importers/otserverOtter'
import { parseProneta } from '../importers/proneta'
import { mergeAssetData, type FieldProvenance } from '../importers/assetQuality'
import type { ImportResult } from '../importers/types'
import { importSources, type ImportSource } from '../importers/sources'
import { createHash } from 'node:crypto'
import { idOf, requireTransaction } from '../identity/access'
import {
  bindImportedIdentity,
  descriptiveFields,
  importObservedAt,
  recordContainment,
  resolveImportedIdentity,
  suggestAdjacentInterfaces,
  suggestAttachmentChange,
  suggestSharedLldpChassis,
} from '../identity/reconcile'
import { scopedKey } from '../identity/keys'
import { withRequestContext } from '../integrations/payload/context'
import { assertSiteAllowsImports } from './importSites'

const parsers = {
  nmap: parseNmap,
  'otserver-otter': parseOTserverOtter,
  proneta: parseProneta,
} satisfies Record<ImportSource, (input: string) => ImportResult>

export const getAssetOverrides = (value: unknown) => {
  const overrides = value && typeof value === 'object' ? (value as Record<string, unknown>) : {}

  return Object.fromEntries(
    userSuppliedAssetFields.flatMap(({ name }) => {
      const fieldValue = overrides[name]
      return typeof fieldValue === 'string' && fieldValue.trim() ? [[name, fieldValue.trim()]] : []
    }),
  )
}

/** Runs within the caller's transaction; transaction commit and rollback belong to the caller. */
const processImportInContext = async ({
  doc,
  data,
  req,
  throwValidationErrors = false,
}: {
  doc: AssetImport
  data: Buffer
  req: PayloadRequest
  throwValidationErrors?: boolean
}): Promise<AssetImport> => {
  const startedAt = Date.now()
  let created = 0
  let updated = 0
  let mutating = false
  let phase = 'parse'
  let site: string | undefined
  let assetCount: number | undefined
  let linkCount: number | undefined
  let skippedAssets = 0
  let assetsProcessed = 0
  let linksProcessed = 0

  try {
    const contents = data.toString('utf8')
    const topology = parsers[doc.source as ImportSource](contents)
    skippedAssets = topology.skippedAssets ?? topology.unresolved?.length ?? 0
    const importedAt = new Date().toISOString()
    site = typeof doc.site === 'object' ? doc.site?.id : doc.site
    assetCount = topology.assets.length
    linkCount = topology.links?.length || 0
    const sourceVersion = topology.sourceVersion || doc.sourceVersion || 'unknown'
    const assetOverrides = getAssetOverrides(doc.assetOverrides)
    const customFieldOverrides =
      doc.customFieldOverrides &&
      typeof doc.customFieldOverrides === 'object' &&
      !Array.isArray(doc.customFieldOverrides)
        ? doc.customFieldOverrides
        : {}

    phase = 'validate-import'
    if (!site) throw new Error('Select a site before importing assets.')
    if (topology.assets.length + (topology.links?.length || 0) > 2000)
      throw new Error(
        'Identity imports are limited to 2000 device/component/link records per transaction. Split this file into smaller scans.',
      )
    phase = 'require-transaction'
    await requireTransaction(req)
    phase = 'check-site-policy'
    await assertSiteAllowsImports(site, req)
    mutating = true
    phase = 'check-replay'
    const appliedKey = scopedKey(
      'import-v1',
      site,
      doc.source,
      createHash('sha256').update(contents).digest('hex'),
      assetOverrides,
      customFieldOverrides,
    )
    const replay = await req.payload.find({
      collection: 'asset-imports',
      depth: 0,
      limit: 1,
      where: { appliedKey: { equals: appliedKey } },
      // The key contains the exact site and immutable processing inputs. It is concealed from API
      // readers, so this narrowly scoped internal lookup must bypass field query visibility.
      overrideAccess: true,
      req,
    })
    if (replay.docs[0]) {
      return withRequestContext(req, { skipAssetImport: true }, () =>
        req.payload.update({
          collection: 'asset-imports',
          id: doc.id,
          overrideAccess: false,
          req,
          context: { skipAssetImport: true },
          data: {
            status: 'completed',
            duplicateOf: replay.docs[0].id,
            createdAssets: 0,
            updatedAssets: 0,
            warnings: 'This exact import and its overrides were already applied.',
          },
        }),
      )
    }

    const assetIDs = new Map<string, string>()
    const componentIDs = new Map<string, string>()
    const createdIDs = new Set<string>()
    const updatedIDs = new Set<string>()

    const importedAssets =
      doc.source === 'nmap'
        ? [...topology.assets].sort((a, b) =>
            importObservedAt(a, importedAt).localeCompare(importObservedAt(b, importedAt)),
          )
        : topology.assets
    // Keep each synchronous or queued import in one bounded transaction.
    for (const asset of importedAssets) {
      phase = 'resolve-identity'
      const { observations, ...assetData } = asset
      if (doc.source === 'nmap' && !asset.lastSeen) {
        skippedAssets++
        topology.unresolved ||= []
        topology.unresolved.push({
          reason: 'Nmap host and scan timestamps are missing or invalid.',
          observations,
        })
        topology.warnings.push(`${asset.name}: missing scan time; evidence requires review.`)
        assetsProcessed++
        continue
      }
      const resolution = await resolveImportedIdentity(asset, String(site), req)
      const current = resolution.current
      const observedAt = importObservedAt(asset, importedAt)
      if (resolution.unresolved) {
        skippedAssets++
        topology.unresolved ||= []
        topology.unresolved.push({ reason: 'Identity requires reconciliation', observations })
        assetsProcessed++
        continue
      }
      const automaticData = {
        ...(doc.source === 'proneta' ? { protocols: ['profinet'] } : {}),
        ...assetData,
      }
      const automaticGroups = observations?.length
        ? observations.map(({ fields, mergeFields, quality, source }) => ({
            data: descriptiveFields(mergeFields || fields),
            quality,
            source,
          }))
        : [
            {
              data: descriptiveFields(automaticData),
              quality: importSources.find((s) => s.value === doc.source)?.quality || 'low',
              source: doc.source,
            },
          ]
      const stale = Boolean(current?.lastSeen && observedAt < current.lastSeen)
      const merged = mergeAssetData((current || {}) as unknown as Record<string, unknown>, [
        ...(resolution.suppressFields
          ? []
          : automaticGroups.map((group) => ({
              ...group,
              data: stale
                ? Object.fromEntries(
                    Object.entries(group.data).filter(
                      ([key]) =>
                        key === 'protocols' ||
                        !(current as unknown as Record<string, unknown>)[key],
                    ),
                  )
                : group.data,
            }))),
        {
          data: {
            customFields: customFieldOverrides,
            ...(!current ? { site } : {}),
            ...assetOverrides,
          },
          quality: 'human',
          source: 'human',
        },
      ])
      if (!current) merged.data.name ||= asset.name || asset.identity?.serial
      if (!current?.lastSeen || observedAt > current.lastSeen) {
        merged.data.lastSeen = observedAt
        merged.changed = true
      }
      if (asset.identity && !current) {
        merged.data.physicalKind =
          asset.identity.scope === 'chassis'
            ? 'chassis'
            : asset.observedViaMAC
              ? 'module'
              : 'device'
        merged.data.serialNumber = asset.identity.serial
      }
      let resolved: Asset

      phase = 'write-asset'
      if (current && merged.changed) {
        resolved = await req.payload.update({
          collection: 'assets',
          context: { assetImport: true },
          data: {
            ...merged.data,
            fieldProvenance: merged.fieldProvenance,
            importSource: doc.source,
            lastImportedAt: importedAt,
            sourceVersion,
          },
          id: String(current.id),
          overrideAccess: false,
          req,
        })
        if (!createdIDs.has(String(current.id)) && !updatedIDs.has(String(current.id))) {
          updatedIDs.add(String(current.id))
          updated++
        }
      } else if (!current) {
        const defaultProvenance: FieldProvenance = {
          assetClass: { quality: 'low', source: 'default' },
          status: { quality: 'low', source: 'default' },
        }
        resolved = await req.payload.create({
          collection: 'assets',
          context: { assetImport: true },
          // Payload applies field defaults, but its generated create type still marks them required.
          data: {
            ...merged.data,
            fieldProvenance: { ...defaultProvenance, ...merged.fieldProvenance },
            importSource: doc.source,
            lastImportedAt: importedAt,
            sourceVersion,
          } as RequiredDataFromCollectionSlug<'assets'>,
          overrideAccess: false,
          req,
        })
        createdIDs.add(String(resolved.id))
        created++
      } else {
        resolved = current
      }
      const assetID = String(resolved.id)
      phase = 'bind-endpoints'
      const endpoints = await bindImportedIdentity(
        asset,
        resolved,
        String(site),
        observedAt,
        resolution.blocked || stale,
        resolution.endpointAsset,
        req,
      )
      if (doc.source === 'nmap') {
        const unboundServices = (asset.services || []).filter(
          (service) =>
            endpoints.filter((endpoint) =>
              endpoint.addresses?.some(({ address }) => address === service.address),
            ).length !== 1,
        )
        if (unboundServices.length)
          topology.warnings.push(
            `${asset.name}: ${unboundServices.length} observed services were retained as evidence but could not be bound to the current endpoint.`,
          )
      }
      if (asset.macAddress && !resolution.blocked) assetIDs.set(asset.macAddress, assetID)
      if (asset.componentRef) componentIDs.set(asset.componentRef, assetID)
      if (!current && asset.macAddress && !asset.identity)
        await suggestAdjacentInterfaces(resolved, asset.macAddress, req)

      for (const observation of observations || []) {
        phase = 'write-observation'
        await req.payload.create({
          collection: 'asset-observations',
          data: {
            asset: assetID,
            endpoint: endpoints[0]?.id,
            identityEvidence: asset.identity,
            fields: observation.fields,
            import: doc.id,
            interfaces: observation.interfaces,
            observedAt: observation.observedAt || observedAt,
            ports: observation.ports,
            quality: observation.quality === 'human' ? 'high' : observation.quality,
            raw: observation.raw === undefined ? null : JSON.parse(JSON.stringify(observation.raw)),
            site,
            source: observation.source,
            warnings: observation.warnings,
          },
          overrideAccess: true,
          req,
        })
      }
      assetsProcessed++
    }

    phase = 'suggest-shared-lldp-chassis'
    await suggestSharedLldpChassis(topology.assets, String(site), req)

    phase = 'record-containment'
    for (const asset of topology.assets) {
      const id = asset.componentRef && componentIDs.get(asset.componentRef)
      const parent = asset.parentComponentRef && componentIDs.get(asset.parentComponentRef)
      if (id && parent)
        await recordContainment(
          asset,
          id,
          parent,
          String(site),
          importObservedAt(asset, importedAt),
          req,
        )
    }

    const findAssetID = async (endpoint: Record<string, unknown>) => {
      phase = 'resolve-topology-endpoint'
      const macAddress = typeof endpoint.macAddress === 'string' ? endpoint.macAddress : ''
      if (!macAddress) return undefined
      if (assetIDs.has(macAddress)) return assetIDs.get(macAddress)
      const result = await req.payload.find({
        collection: 'network-endpoints',
        depth: 0,
        limit: 1,
        overrideAccess: false,
        req,
        where: {
          and: [
            { macAddress: { equals: macAddress } },
            { site: { equals: site } },
            { endedAt: { exists: false } },
          ],
        },
      })
      return idOf(result.docs[0]?.asset) || undefined
    }

    for (const link of topology.links || []) {
      const localAsset = await findAssetID(link.local)
      const remoteAsset = await findAssetID(link.remote)
      phase = 'suggest-attachment-change'
      if (localAsset && remoteAsset && typeof link.local.portId === 'string')
        await suggestAttachmentChange(
          String(site),
          localAsset,
          remoteAsset,
          link.local.portId,
          link.observedAt,
          req,
        )
      phase = 'write-topology-link'
      await req.payload.create({
        collection: 'topology-links',
        data: {
          import: doc.id,
          local: link.local,
          localAsset,
          observedAt: link.observedAt,
          raw: link.raw === undefined ? null : JSON.parse(JSON.stringify(link.raw)),
          remote: link.remote,
          remoteAsset,
          site,
          source: link.source,
        },
        overrideAccess: true,
        req,
      })
      linksProcessed++
    }

    phase = 'complete-import'
    const durationSeconds = (Date.now() - startedAt) / 1000
    const warnings = [
      ...topology.warnings,
      ...(topology.unresolved?.length
        ? [`${topology.unresolved.length} observation(s) require identity reconciliation.`]
        : []),
      ...(durationSeconds > 30 ? [`Import took ${durationSeconds.toFixed(1)} seconds.`] : []),
    ]

    if (durationSeconds > 30) {
      console.warn(`Import ${doc.id} took ${durationSeconds.toFixed(1)} seconds.`)
    }

    return withRequestContext(req, { appliedImportKey: appliedKey, skipAssetImport: true }, () =>
      req.payload.update({
        collection: 'asset-imports',
        context: { skipAssetImport: true, appliedImportKey: appliedKey },
        data: {
          createdAssets: created,
          appliedKey,
          error: null,
          projectName: topology.projectName,
          scanMetadata: topology.scanMetadata,
          skippedAssets,
          sourceVersion,
          status: 'completed',
          topologyName: topology.topologyName,
          unresolved: topology.unresolved,
          updatedAssets: updated,
          warnings: warnings.join('\n') || null,
        },
        id: doc.id,
        overrideAccess: false,
        req,
      }),
    )
  } catch (error) {
    if (!throwValidationErrors)
      req.payload.logger.error({
        event: 'asset-import.failed',
        importID: String(doc.id),
        source: doc.source,
        ...(site ? { siteID: String(site) } : {}),
        phase,
        assetCount,
        assetsProcessed,
        assetsCreatedBeforeFailure: created,
        assetsUpdatedBeforeFailure: updated,
        linkCount,
        linksProcessed,
        durationMs: Date.now() - startedAt,
        err: error,
      })
    // A write failure must escape the hook so Payload rolls back the entire inventory transaction.
    if (mutating || throwValidationErrors) throw error
    return withRequestContext(req, { skipAssetImport: true }, () =>
      req.payload.update({
        collection: 'asset-imports',
        context: { skipAssetImport: true },
        data: {
          createdAssets: created,
          error: error instanceof Error ? error.message : 'Import failed.',
          status: 'failed',
          updatedAssets: updated,
        },
        id: doc.id,
        overrideAccess: false,
        req,
      }),
    )
  }
}

export const processImport = async (
  input: Parameters<typeof processImportInContext>[0],
): Promise<AssetImport> =>
  withRequestContext(
    input.req,
    {
      assetImport: true,
      importWrite: true,
      identityImportSource: input.doc.source,
    },
    () => processImportInContext(input),
  )
