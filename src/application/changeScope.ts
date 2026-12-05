import { APIError, type PayloadRequest, type Where } from 'payload'
import { getAuthorization, getSiteAndDescendantIDs, relationshipID } from '../access/authorization'
import { mongoSession } from '../integrations/payload/mongo'
import { changeManagementEnabled } from './settings'

export const changeTargetTypes = ['production-line', 'work-cell', 'process-cell'] as const
export const changeTargetWhere: Where = { 'type.isa95Element': { in: [...changeTargetTypes] } }

export const canUseChanges = async (req: PayloadRequest) => {
  if (req.user?.collection !== 'users' || req.context.otterScannerID) return false
  const access = await getAuthorization(req)
  return (
    (access.isAdmin || access.readableSiteIDs.length > 0) && (await changeManagementEnabled(req))
  )
}

export const assertWritableChangeSite = async (req: PayloadRequest, site: string) => {
  const access = await getAuthorization(req)
  if (!access.isAdmin && !access.writableSiteIDs.includes(site))
    throw new APIError('You do not have write access to this site.', 403)
}

export const assertChangeTarget = async (req: PayloadRequest, site: string) => {
  const { totalDocs } = await req.payload.count({
    collection: 'sites',
    req,
    overrideAccess: false,
    where: { and: [{ id: { equals: site } }, changeTargetWhere] },
  })
  if (!totalDocs) throw new APIError('Select a production line, work cell, or process cell.', 400)
}

export const lockChangeTarget = async (req: PayloadRequest, site: string) => {
  const session = await mongoSession(req)
  if (!session) throw new APIError('Change writes require a database transaction.', 503)
  const { ObjectId } = req.payload.db.connection.base.Types
  // The reference and deletion must compete for the same site document.
  const { matchedCount } = await req.payload.db.collections.sites.collection.updateOne(
    { _id: new ObjectId(site) },
    { $inc: { changeReferenceRevision: 1 } },
    { session },
  )
  if (!matchedCount) throw new APIError('The selected production site no longer exists.', 409)
}

export const changeSiteAncestors = async (req: PayloadRequest, site: string) => {
  const ancestors = new Map<string, string>()
  let current: string | undefined = site
  while (current && !ancestors.has(current)) {
    // A cell writer may not be able to read its parents. Only IDs are needed for role scope.
    const node = await req.payload.findByID({
      collection: 'sites',
      id: current,
      depth: 0,
      disableErrors: true,
      overrideAccess: true,
      select: { parent: true, type: true },
      req,
    })
    if (!node) break
    ancestors.set(current, String(relationshipID(node.type)))
    const parent = relationshipID(node.parent)
    current = parent ? String(parent) : undefined
  }
  return ancestors
}

export const writableChangeSiteForAsset = async (req: PayloadRequest, site: string) => {
  if (!(await canUseChanges(req))) return undefined
  const ancestors = await changeSiteAncestors(req, site)
  const eligible = await req.payload.find({
    collection: 'site-types',
    depth: 0,
    pagination: false,
    overrideAccess: false,
    req,
    select: { isa95Element: true },
    where: { isa95Element: { in: [...changeTargetTypes] } },
  })
  const types = new Set(eligible.docs.map(({ id }) => id))
  const access = await getAuthorization(req)
  return [...ancestors].find(
    ([id, type]) => types.has(type) && (access.isAdmin || access.writableSiteIDs.includes(id)),
  )?.[0]
}

export const eligibleChangeAssignees = async (
  req: PayloadRequest,
  site: string,
  userID?: string,
) => {
  await assertWritableChangeSite(req, site)
  const ancestors = await changeSiteAncestors(req, site)
  if (!ancestors.has(site)) return []
  const roles = await req.payload.find({
    collection: 'user-roles',
    depth: 0,
    overrideAccess: true,
    pagination: false,
    req,
    select: { isAdmin: true, permissions: true },
    where: {
      or: [{ isAdmin: { equals: true } }, { 'permissions.site': { in: [...ancestors.keys()] } }],
    },
  })
  const eligible = roles.docs.filter(
    (role) =>
      role.isAdmin ||
      role.permissions?.some(
        (permission) =>
          permission.access === 'read-write' &&
          ancestors.has(String(relationshipID(permission.site))),
      ),
  )
  const { docs } = await req.payload.find({
    collection: 'users',
    depth: 0,
    overrideAccess: true,
    pagination: false,
    req,
    select: { name: true },
    sort: 'name',
    where: {
      role: { in: eligible.map(({ id }) => id) },
      ...(userID ? { id: { equals: userID } } : {}),
    },
  })
  return docs.map(({ id, name }) => ({ id, name: name?.trim() || `User ${id.slice(-6)}` }))
}

export const changeAssigneeOptions = async (req: PayloadRequest) => {
  if (!(await canUseChanges(req))) throw new APIError('Changes are unavailable.', 403)
  const site = req.query?.site
  if (typeof site !== 'string' || !/^[a-f\d]{24}$/i.test(site))
    throw new APIError('Select a production line or cell.', 400)
  await assertWritableChangeSite(req, site)
  await assertChangeTarget(req, site)
  return Response.json(await eligibleChangeAssignees(req, site))
}

export const findChangeConflicts = async (
  req: PayloadRequest,
  change: { id: string; site: string; plannedStart: string; plannedEnd: string },
) => {
  const ancestors = await changeSiteAncestors(req, change.site)
  const { docs: lineTypes } = await req.payload.find({
    collection: 'site-types',
    depth: 0,
    overrideAccess: false,
    pagination: false,
    req,
    select: { isa95Element: true },
    where: { isa95Element: { equals: 'production-line' } },
  })
  const typeIDs = new Set(lineTypes.map(({ id }) => id))
  const line = [...ancestors].find(([, type]) => typeIDs.has(type))?.[0]
  const sites = await getSiteAndDescendantIDs([line ?? change.site], req)
  return req.payload.find({
    collection: 'changes',
    depth: 0,
    limit: 5,
    overrideAccess: false,
    req,
    select: { changeNumber: true, title: true, plannedStart: true, plannedEnd: true },
    sort: 'plannedStart',
    where: {
      id: { not_equals: change.id },
      site: { in: sites },
      status: { in: ['scheduled', 'in-progress'] },
      plannedStart: { less_than: change.plannedEnd },
      plannedEnd: { greater_than: change.plannedStart },
    },
  })
}
