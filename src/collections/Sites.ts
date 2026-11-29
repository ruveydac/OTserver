import {
  APIError,
  type CollectionAfterChangeHook,
  type CollectionBeforeChangeHook,
  type CollectionBeforeDeleteHook,
  type CollectionBeforeValidateHook,
  type CollectionConfig,
  type FilterOptionsProps,
  type Where,
} from 'payload'

import {
  canCreateSite,
  canReadSites,
  canWriteSites,
  enforceWritableParent,
  getAuthorization,
  getSiteAndDescendantIDs,
  relationshipID,
} from '../access/authorization'
import { enforceSiteType, siteTypeField } from './SiteTypes'
import {
  lockVirtualSystemReferences,
  virtualReferenceRevision,
} from '../application/virtualSystemReferences'

export const filterSiteParents = async ({
  id,
  req,
}: Pick<FilterOptionsProps, 'id' | 'req'>): Promise<true | Where> => {
  const conditions: Where[] = []
  if (id) conditions.push({ id: { not_in: await getSiteAndDescendantIDs([id], req) } })

  if (req.user) {
    const authorization = await getAuthorization(req)
    if (!authorization.isAdmin) conditions.push({ id: { in: authorization.writableSiteIDs } })
  }

  return conditions.length ? { and: conditions } : true
}

const preventHierarchyCycles: CollectionBeforeChangeHook = async ({ data, originalDoc, req }) => {
  const siteID = relationshipID(originalDoc?.id)
  let parentID = relationshipID(Object.hasOwn(data, 'parent') ? data.parent : originalDoc?.parent)

  if (!siteID || !parentID) return data

  const visited = new Set([String(siteID)])
  while (parentID) {
    if (visited.has(String(parentID))) {
      throw new APIError('A site cannot be its own parent or descendant.', 400)
    }

    visited.add(String(parentID))
    const parent = await req.payload.findByID({
      collection: 'sites',
      depth: 0,
      id: parentID,
      overrideAccess: true,
      req,
    })
    parentID = relationshipID(parent.parent)
  }

  return data
}

const setSitePath: CollectionBeforeValidateHook = async ({ data, originalDoc, req }) => {
  if (!data) return data
  const site = { ...originalDoc, ...data }
  if (typeof site.name !== 'string') return data

  const parentID = relationshipID(site.parent)
  if (!parentID) {
    data.path = site.name
    return data
  }

  const parent = await req.payload.findByID({
    collection: 'sites',
    depth: 0,
    id: parentID,
    overrideAccess: true,
    req,
    select: { name: true, path: true },
  })
  data.path = `${parent.path || parent.name} / ${site.name}`
  return data
}

const updateDescendantPaths: CollectionAfterChangeHook = async ({
  doc,
  operation,
  previousDoc,
  req,
}) => {
  if (operation !== 'update' || doc.path === previousDoc.path) return doc

  const children = await req.payload.find({
    collection: 'sites',
    depth: 0,
    overrideAccess: true,
    pagination: false,
    req,
    where: { parent: { equals: doc.id } },
  })
  for (const child of children.docs) {
    await req.payload.update({
      collection: 'sites',
      data: {},
      id: child.id,
      overrideAccess: true,
      req,
    })
  }

  return doc
}

const preventDeletingUsedSites: CollectionBeforeDeleteHook = async ({ id, req }) => {
  await lockVirtualSystemReferences([{ collection: 'sites', id }], req)
  // MongoDB sessions cannot run parallel operations inside one transaction.
  const children = await req.payload.count({
    collection: 'sites',
    overrideAccess: true,
    req,
    where: { parent: { equals: id } },
  })
  const assets = await req.payload.count({
    collection: 'assets',
    trash: true,
    overrideAccess: true,
    req,
    where: { site: { equals: id } },
  })
  const imports = await req.payload.count({
    collection: 'asset-imports',
    overrideAccess: true,
    req,
    where: { site: { equals: id } },
  })
  const roles = await req.payload.count({
    collection: 'user-roles',
    overrideAccess: true,
    req,
    where: { 'permissions.site': { equals: id } },
  })
  const otters = await req.payload.count({
    collection: 'otter-scanners',
    overrideAccess: true,
    req,
    where: { site: { equals: id } },
  })
  const vulnerabilityReviews = await req.payload.count({
    collection: 'asset-vulnerability-reviews',
    overrideAccess: true,
    req,
    where: { site: { equals: id } },
  })
  const changes = await req.payload.count({
    collection: 'changes',
    overrideAccess: true,
    req,
    where: { site: { equals: id } },
  })
  if (changes.totalDocs)
    throw new APIError('This site cannot be deleted because it has change records.', 400)

  const virtualSystems = await req.payload.count({
    collection: 'virtual-systems',
    trash: true,
    overrideAccess: true,
    req,
    where: { site: { equals: id } },
  })
  if (
    children.totalDocs ||
    assets.totalDocs ||
    virtualSystems.totalDocs ||
    imports.totalDocs ||
    roles.totalDocs ||
    otters.totalDocs ||
    vulnerabilityReviews.totalDocs
  ) {
    throw new APIError(
      'Move or delete this site’s child sites, assets and virtual systems (including Trash), imports, Otter scanners, vulnerability reviews, and role permissions before deleting it.',
      400,
    )
  }
}

export const Sites: CollectionConfig = {
  slug: 'sites',
  labels: { singular: 'Site', plural: 'Sites' },
  access: {
    create: canCreateSite,
    delete: canWriteSites,
    read: canReadSites,
    update: canWriteSites,
  },
  admin: {
    components: {
      views: { list: { Component: '@/components/SiteTreeView' } },
    },
    defaultColumns: ['name', 'type', 'parent', 'updatedAt'],
    description:
      'Organize geographic and production sites in one hierarchy using your own site types.',
    group: 'OT inventory',
    listSearchableFields: ['name', 'description'],
    useAsTitle: 'path',
  },
  defaultSort: 'path',
  fields: [
    { ...virtualReferenceRevision },
    {
      name: 'name',
      type: 'text',
      index: true,
      required: true,
    },
    {
      name: 'path',
      type: 'text',
      admin: { hidden: true },
      index: true,
    },
    {
      name: 'changeReferenceRevision',
      type: 'number',
      admin: { hidden: true },
      access: { create: () => false, read: () => false, update: () => false },
    },
    {
      name: 'siteIDDisplay',
      type: 'ui',
      admin: { components: { Field: '@/components/SiteIDField' } },
    },
    siteTypeField,
    {
      name: 'parent',
      type: 'relationship',
      admin: { description: 'Optional parent site; nesting can be as deep as needed.' },
      filterOptions: filterSiteParents,
      index: true,
      maxDepth: 1,
      relationTo: 'sites',
    },
    {
      name: 'description',
      type: 'textarea',
    },
  ],
  hooks: {
    afterChange: [updateDescendantPaths],
    beforeValidate: [setSitePath],
    beforeChange: [enforceWritableParent, preventHierarchyCycles, enforceSiteType],
    beforeDelete: [preventDeletingUsedSites],
  },
}
