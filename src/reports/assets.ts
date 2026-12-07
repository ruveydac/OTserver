import type { PayloadRequest, Where } from 'payload'

import type { Asset, AssetInstallation, NetworkEndpoint, ServiceBinding } from '../payload-types'
import { idOf } from '../identity/access'
import { metadataLicense, type MetadataMatch } from '../metadata/catalog'
import { activeCatalog, type ActiveCatalog } from '../metadata/runtime'
import { record } from '../vulnerabilities/matching'

const relatedRecords = async (
  req: PayloadRequest,
  collection: 'network-endpoints' | 'service-bindings' | 'asset-installations',
  assetID: string,
) => {
  const docs: (NetworkEndpoint | ServiceBinding | AssetInstallation)[] = []
  let after: string | undefined
  for (;;) {
    const page = await req.payload.find({
      collection,
      depth: 0,
      limit: 100,
      pagination: false,
      sort: 'id',
      overrideAccess: false,
      req,
      where: {
        and: [
          collection === 'asset-installations'
            ? {
                or: [{ parent: { equals: assetID } }, { module: { equals: assetID } }],
                removedAt: { exists: false },
              }
            : { asset: { equals: assetID }, endedAt: { exists: false } },
          ...(after ? [{ id: { greater_than: after } }] : []),
        ],
      },
    })
    docs.push(...page.docs)
    if (page.docs.length < 100) return docs
    after = page.docs.at(-1)!.id
  }
}

export async function* reportAssets(
  req: PayloadRequest,
  cutoff: string,
  withRelations: boolean,
  where?: Where,
): AsyncGenerator<{ asset: Asset; row: Record<string, unknown> }> {
  let after: string | undefined
  let snapshot: ActiveCatalog | undefined
  for (;;) {
    const assets = await req.payload.find({
      collection: 'assets',
      depth: 0,
      limit: 100,
      pagination: false,
      sort: 'id',
      overrideAccess: false,
      req,
      where: {
        and: [
          where || {},
          { createdAt: { less_than_equal: cutoff } },
          ...(after ? [{ id: { greater_than: after } }] : []),
        ],
      },
    })
    const sites = new Map<string, { name: string; path?: string | null }>()
    const classes = new Map<string, string>()
    const fields = new Map<string, string>()
    if (withRelations && assets.docs.length) {
      const sitePage = await req.payload.find({
        collection: 'sites',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        req,
        select: { name: true, path: true },
        where: { id: { in: assets.docs.map((asset) => idOf(asset.site)) } },
      })
      for (const site of sitePage.docs) sites.set(site.id, site)
      const classPage = await req.payload.find({
        collection: 'asset-classes',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        req,
        select: { name: true },
        where: { id: { in: assets.docs.map((asset) => idOf(asset.assetClass)).filter(Boolean) } },
      })
      for (const entry of classPage.docs) classes.set(entry.id, entry.name)
      const fieldIDs = [
        ...new Set(assets.docs.flatMap((asset) => Object.keys(record(asset.customFields)))),
      ]
      for (let index = 0; index < fieldIDs.length; index += 100) {
        const page = await req.payload.find({
          collection: 'asset-fields',
          depth: 0,
          limit: 100,
          pagination: false,
          overrideAccess: false,
          req,
          select: { label: true },
          where: { id: { in: fieldIDs.slice(index, index + 100) } },
        })
        for (const field of page.docs) fields.set(field.id, field.label)
      }
    }

    for (const asset of assets.docs) {
      const siteID = idOf(asset.site)
      const match = asset.metadataMatch as MetadataMatch | null | undefined
      if (withRelations && match) snapshot ??= await activeCatalog(req.payload, req)
      const current =
        snapshot && match?.catalogRevision === snapshot.revision ? snapshot : undefined
      const row = {
        ...asset,
        site: sites.get(siteID)?.name ?? siteID,
        siteID,
        sitePath: sites.get(siteID)?.path,
        assetClassName: classes.get(idOf(asset.assetClass)),
        customFieldDetails: Object.entries(record(asset.customFields)).map(([id, value]) => ({
          id,
          label: fields.get(id) ?? id,
          value,
        })),
        endpoints: withRelations ? await relatedRecords(req, 'network-endpoints', asset.id) : [],
        services: withRelations ? await relatedRecords(req, 'service-bindings', asset.id) : [],
        installations: withRelations
          ? await relatedRecords(req, 'asset-installations', asset.id)
          : [],
        connectedCatalogRevision: snapshot?.revision,
        connectedCatalogStatus: !match
          ? 'not-assessed'
          : !snapshot || snapshot.revision === 'unloaded'
            ? 'unavailable'
            : current
              ? match?.status
              : 'stale',
        connectedManufacturers: current
          ? current.catalog.manufacturers
              .filter(({ id }) => match?.manufacturerIDs?.includes(id))
              .map(({ id, data }) => ({ id, data }))
          : [],
        connectedDevices: current
          ? current.catalog.devices
              .filter(({ id }) => match?.products?.some((product) => product.id === id))
              .map(({ id, manufacturer_id, device_type_id, data }) => ({
                id,
                manufacturer_id,
                device_type_id,
                data,
              }))
          : [],
        connectedInformationLicense: current ? metadataLicense : undefined,
      }
      yield { asset, row }
    }
    if (assets.docs.length < 100) break
    after = assets.docs.at(-1)!.id
  }
}

export const reportAssetColumns = async (req: PayloadRequest, cutoff: string, where?: Where) => {
  // Discover sparse fields without retaining inventory or loading related records twice.
  const columns = new Set<string>()
  for await (const { row } of reportAssets(req, cutoff, false, where))
    for (const key of Object.keys(row)) columns.add(key)
  return columns.size ? [...columns] : ['id']
}
