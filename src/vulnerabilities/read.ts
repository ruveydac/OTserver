import { APIError, type PayloadRequest } from 'payload'

import { loadAssetVulnerabilityReviews } from './reviews'

export const readAssetVulnerabilities = async (id: string, req: PayloadRequest) => {
  if (
    !req.user ||
    req.user.collection !== 'users' ||
    req.context.otterScannerID ||
    'otterScannerID' in req.user
  )
    throw new APIError('Authentication required.', 401)

  const asset = await req.payload.findByID({
    collection: 'assets',
    id,
    depth: 0,
    overrideAccess: false,
    req,
  })
  const { findings, potential, resolved } = await loadAssetVulnerabilityReviews(
    req.payload,
    asset,
    {
      req,
    },
  )
  return { findings, potential, resolved }
}

export const assetVulnerabilitiesEndpoint = async (req: PayloadRequest) =>
  Response.json(await readAssetVulnerabilities(String(req.routeParams?.id || ''), req))
