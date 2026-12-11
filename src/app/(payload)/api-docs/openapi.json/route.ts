import config from '@payload-config'
import { getPayload } from 'payload'

import { getApiDocument } from '@/apiDocs/openapi'

export async function GET(request: Request) {
  const payload = await getPayload({ config })
  const { user } = await payload.auth({ headers: request.headers, canSetHeaders: false })
  if (!user || 'otterScannerID' in user)
    return new Response(null, { status: 401, headers: { 'Cache-Control': 'private, no-store' } })

  // Fail closed: any lookup problem yields the filtered non-admin document.
  let isAdmin = false
  try {
    const userDoc = await payload.findByID({ collection: 'users', id: user.id, depth: 0 })
    const roleRef = (userDoc as { role?: unknown }).role
    const roleID =
      typeof roleRef === 'string' ? roleRef : (roleRef as { id?: string } | undefined)?.id
    if (roleID) {
      const role = await payload.findByID({ collection: 'user-roles', id: roleID, depth: 0 })
      isAdmin = (role as { isAdmin?: unknown }).isAdmin === true
    }
  } catch {
    isAdmin = false
  }

  return Response.json(await getApiDocument(payload, isAdmin), {
    headers: { 'Cache-Control': 'private, no-store' },
  })
}
