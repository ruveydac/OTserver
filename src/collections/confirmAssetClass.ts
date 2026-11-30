import { APIError, type PayloadHandler } from 'payload'
import { relationshipID } from '../access/authorization'
import { inTransaction } from '../integrations/payload/transactions'

export const confirmAssetClass: PayloadHandler = async (req) => {
  if (!req.user || req.context.otterScannerID)
    throw new APIError('User authentication is required to confirm an asset class.', 403)
  const id = req.routeParams?.id
  const expected = req.url ? new URL(req.url).searchParams.get('updatedAt') : null
  if ((typeof id !== 'string' && typeof id !== 'number') || !String(id) || !expected)
    throw new APIError('Select a current asset to confirm.', 400)

  await inTransaction(req, async () => {
    const asset = await req.payload.findByID({
      collection: 'assets',
      id: String(id),
      depth: 0,
      overrideAccess: false,
      req,
    })
    if (asset.updatedAt !== expected)
      throw new APIError('This asset changed. Reload it before confirming its class.', 409)
    const classID = relationshipID(asset.assetClass)
    if (!classID) throw new APIError('This asset has no class to confirm.', 400)
    req.context.assetClassConfirmation = true
    try {
      await req.payload.update({
        collection: 'assets',
        id: String(id),
        data: { assetClass: String(classID) },
        overrideAccess: false,
        req,
      })
    } finally {
      delete req.context.assetClassConfirmation
    }
  })
  return Response.json({ confirmed: true })
}
