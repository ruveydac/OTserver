import { buildOpenApiDocument } from '@seshuk/payload-plugin-openapi'
import type { Payload } from 'payload'

// Non-admins never receive access-control/configuration collections (see AGENTS.md):
// they see only the inventory collections, self-service auth operations, and health probes.
const userVisiblePath =
  /^\/api\/(assets|sites|asset-classes|tags|tag-groups|asset-imports)(\/|$)|^\/api\/users\/(login|logout|me|access|refresh-token|forgot-password|reset-password|unlock)$|^\/api\/health\/ready$|^\/health\/live$|^\/api-docs\/openapi\.json$/

export const getApiDocument = async (payload: Payload, isAdmin = false) => {
  const options = payload.config.custom?.['@seshuk/payload-plugin-openapi']
  if (!options) throw new Error('The OpenAPI plugin is not configured.')
  const document = (await buildOpenApiDocument({ payload, options })) as {
    paths?: Record<string, unknown>
    components?: {
      schemas?: Record<string, unknown>
      securitySchemes?: Record<string, unknown>
    }
  }
  if (isAdmin) return document

  for (const path of Object.keys(document.paths || {}))
    if (!userVisiblePath.test(path)) delete document.paths![path]

  const usedSchemes = new Set(
    [
      ...JSON.stringify(document.paths || {}).matchAll(
        /"(PayloadToken|OtterMachine|McpBearer)":\[\]/g,
      ),
    ].map(([, name]) => name),
  )
  for (const name of Object.keys(document.components?.securitySchemes || {}))
    if (!usedSchemes.has(name)) delete document.components!.securitySchemes![name]

  // Prune schemas of filtered-out collections so nothing but referenced schemas survives.
  const referenced = new Set(
    [...JSON.stringify(document).matchAll(/"#\/components\/schemas\/([^"]+)"/g)].map(
      ([, name]) => name,
    ),
  )
  for (const name of Object.keys(document.components?.schemas || {}))
    if (!referenced.has(name)) delete document.components!.schemas![name]

  return document
}
