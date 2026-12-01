import { APIError, type PayloadHandler } from 'payload'
import { getAuthorization, relationshipID } from '../access/authorization'
import { inTransaction } from '../integrations/payload/transactions'

const editable = new Set([
  'assetNumber',
  'hostname',
  'supportedProtocols',
  'deviceLogging',
  'deviceAccounts',
  'assetClass',
  'ipAddress',
  'macAddress',
  'vendor',
  'model',
  'operatingSystem',
  'location',
  'protocols',
  'inventoryReviewedAt',
  'inventoryReviewedBy',
  'inventoryReviewNotes',
  'inventoryReviewDue',
  'inventoryNotApplicable',
])

const inputBody = async (req: Request) => {
  const reader = req.body?.getReader()
  if (!reader) throw new APIError('A JSON review is required.', 400)
  const chunks: Uint8Array[] = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > 512 * 1024) {
      await reader.cancel()
      throw new APIError('Review updates are limited to 512 KiB.', 413)
    }
    chunks.push(value)
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown
  } catch {
    throw new APIError('Invalid review JSON.', 400)
  }
}

export const saveInventoryReview =
  (collection: 'assets' | 'virtual-systems'): PayloadHandler =>
  async (req) => {
    if (!req.user || req.context.otterScannerID)
      throw new APIError('User authentication is required to update inventory.', 403)
    const id = req.routeParams?.id
    if (typeof id !== 'string' || !id) throw new APIError('Select an asset to update.', 400)
    if (req.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json')
      throw new APIError('Send review changes as application/json.', 415)
    const body = await inputBody(req as Request)
    if (!body || typeof body !== 'object' || Array.isArray(body))
      throw new APIError('Invalid review update.', 400)
    const input = body as Record<string, unknown>
    const changes = input.changes
    if (
      typeof input.updatedAt !== 'string' ||
      !changes ||
      typeof changes !== 'object' ||
      Array.isArray(changes) ||
      Object.keys(changes).some(
        (key) => !editable.has(key) && !(collection === 'virtual-systems' && key === 'services'),
      ) ||
      (Object.hasOwn(input, 'criticality') &&
        input.criticality !== null &&
        typeof input.criticality !== 'string') ||
      (Object.hasOwn(input, 'createRule') && input.createRule !== true) ||
      (input.createRule && collection !== 'assets')
    )
      throw new APIError('Invalid review fields.', 400)
    const fields = changes as Record<string, unknown>
    if (!Object.keys(fields).length && !Object.hasOwn(input, 'criticality'))
      throw new APIError('There are no changes to save.', 400)

    await inTransaction(req, async () => {
      const asset = await req.payload.findByID({
        collection,
        id,
        depth: 0,
        overrideAccess: false,
        req,
      })
      if (asset.updatedAt !== input.updatedAt)
        throw new APIError('This record changed. Reload it before saving.', 409)
      if (input.createRule) {
        const authorization = await getAuthorization(req)
        if (!authorization.isAdmin)
          throw new APIError('Only administrators can create class rules.', 403)
        const previousID = relationshipID(asset.assetClass)
        const targetID = fields.assetClass
        if (typeof targetID !== 'string' || !targetID || targetID === previousID)
          throw new APIError('Select a new asset class before creating a rule.', 400)
        const previous = previousID
          ? await req.payload.findByID({
              collection: 'asset-classes',
              id: previousID,
              depth: 0,
              overrideAccess: false,
              req,
            })
          : null
        const target = await req.payload.findByID({
          collection: 'asset-classes',
          id: targetID,
          depth: 0,
          overrideAccess: false,
          req,
        })
        if ((previous && previous.legacyKey !== 'other') || target.legacyKey === 'other')
          throw new APIError(
            'Rules can only be suggested when replacing an empty or Other class.',
            400,
          )
        const vendor = fields.vendor === undefined ? asset.vendor : fields.vendor
        const model = fields.model === undefined ? asset.model : fields.model
        if (
          typeof vendor !== 'string' ||
          typeof model !== 'string' ||
          !vendor.trim() ||
          !model.trim() ||
          vendor.length > 100 ||
          model.length > 100
        )
          throw new APIError('Enter a manufacturer and model before creating a rule.', 400)
        const exact = (value: string) => `^${value.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`
        const conditions = [
          { field: 'vendor' as const, regex: exact(vendor) },
          { field: 'model' as const, regex: exact(model) },
        ]
        if (
          !target.assignmentRules?.some(
            (rule) =>
              rule.conditions?.length === 2 &&
              rule.conditions.every(
                (condition, index) =>
                  condition.field === conditions[index].field &&
                  condition.regex === conditions[index].regex,
              ),
          )
        ) {
          await req.payload.update({
            collection: 'asset-classes',
            id: targetID,
            data: {
              assignmentRules: [...(target.assignmentRules || []), { enabled: true, conditions }],
            },
            overrideAccess: false,
            req,
          })
        }
      }
      if (Object.hasOwn(input, 'criticality')) {
        const groups = await req.payload.find({
          collection: 'tag-groups',
          depth: 0,
          limit: 1,
          overrideAccess: false,
          req,
          where: { systemKey: { equals: 'criticality' } },
        })
        if (!groups.docs[0]) throw new APIError('Criticality tags are not configured.', 400)
        const tags = await req.payload.find({
          collection: 'tags',
          depth: 0,
          pagination: false,
          overrideAccess: false,
          req,
          where: {
            and: [{ group: { equals: groups.docs[0].id } }, { manual: { equals: true } }],
          },
        })
        const criticalityIDs = new Set(tags.docs.map(({ id: tagID }) => String(tagID)))
        if (input.criticality !== null && !criticalityIDs.has(input.criticality as string))
          throw new APIError('Select an available criticality tag.', 400)
        fields.manualTags = [
          ...(asset.manualTags || [])
            .map(relationshipID)
            .filter((tagID): tagID is string => Boolean(tagID))
            .filter((tagID) => !criticalityIDs.has(tagID)),
          ...(input.criticality ? [input.criticality] : []),
        ]
      }
      await req.payload.update({
        collection,
        id,
        data: fields as never,
        overrideAccess: false,
        req,
      })
    })
    return Response.json({ saved: true })
  }
