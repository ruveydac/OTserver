import { APIError, type CollectionBeforeChangeHook, type Field, type PayloadRequest } from 'payload'
import { relationshipID } from '../access/authorization'
import { mongoSession } from '../integrations/payload/mongo'

type Reference = { collection: 'sites' | 'asset-classes' | 'tags'; id: number | string }

export const virtualReferenceRevision: Field = {
  name: 'virtualSystemReferenceRevision',
  type: 'number',
  defaultValue: 0,
  admin: { hidden: true },
  access: { create: () => false, read: () => false, update: () => false },
}

export const lockVirtualSystemReferences = async (references: Reference[], req: PayloadRequest) => {
  if (!references.length) return
  const session = await mongoSession(req)
  if (!session) throw new APIError('Virtual-system references require a database transaction.', 503)
  const ObjectId = req.payload.db.connection.base.Types.ObjectId
  for (const { collection, id } of references.sort((a, b) =>
    `${a.collection}:${a.id}`.localeCompare(`${b.collection}:${b.id}`),
  )) {
    if (!ObjectId.isValid(String(id))) throw new APIError('Select an existing reference.', 400)
    const result = await req.payload.db.collections[collection].collection.updateOne(
      { _id: new ObjectId(String(id)) },
      { $inc: { virtualSystemReferenceRevision: 1 } },
      { session },
    )
    if (!result.matchedCount) throw new APIError('Select an existing reference.', 400)
  }
}

export const enforceVirtualSystemReferences: CollectionBeforeChangeHook = async ({
  data,
  originalDoc,
  req,
}) => {
  const references: Reference[] = []
  for (const [field, collection] of [
    ['site', 'sites'],
    ['assetClass', 'asset-classes'],
  ] as const) {
    const id = relationshipID(data[field])
    if (id && String(id) !== String(relationshipID(originalDoc?.[field])))
      references.push({ collection, id })
  }
  if (Array.isArray(data.manualTags)) {
    const previous = new Set((originalDoc?.manualTags || []).map(relationshipID).map(String))
    for (const id of new Set(data.manualTags.map(relationshipID)))
      if (id && !previous.has(String(id))) references.push({ collection: 'tags', id })
  }
  await lockVirtualSystemReferences(references, req)
  return data
}
