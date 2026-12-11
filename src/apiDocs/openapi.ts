import { buildOpenApiDocument } from '@seshuk/payload-plugin-openapi'
import type { Payload } from 'payload'

// Non-admins never receive access-control/configuration collections (see AGENTS.md):
// they see only the inventory collections, self-service auth operations, and health probes.
const userVisiblePath =
  /^\/api\/(assets|sites|asset-classes|tags|tag-groups|asset-imports)(\/|$)|^\/api\/users\/(login|logout|me|access|refresh-token|forgot-password|reset-password|unlock)$|^\/api\/health\/ready$|^\/health\/live$|^\/api-docs\/openapi\.json$/

type OpenApiDocument = {
  paths?: Record<string, unknown>
  components?: {
    schemas?: Record<string, unknown>
    securitySchemes?: Record<string, unknown>
  }
}

export const filterUserApiDocument = <T extends OpenApiDocument>(document: T): T => {
  const paths = document.paths || {}
  for (const path of Object.keys(paths)) if (!userVisiblePath.test(path)) delete paths[path]

  const usedSchemes = new Set(
    [...JSON.stringify(paths).matchAll(/"(PayloadToken|OtterMachine|McpBearer)":\[\]/g)].map(
      ([, name]) => name,
    ),
  )
  const securitySchemes = document.components?.securitySchemes || {}
  for (const name of Object.keys(securitySchemes))
    if (!usedSchemes.has(name)) delete securitySchemes[name]

  // Prune schemas of filtered-out collections so nothing but referenced schemas survives.
  const referenced = new Set(
    [...JSON.stringify(document).matchAll(/"#\/components\/schemas\/([^"]+)"/g)].map(
      ([, name]) => name,
    ),
  )
  const schemas = document.components?.schemas || {}
  for (const name of Object.keys(schemas)) if (!referenced.has(name)) delete schemas[name]

  return document
}

export const getApiDocument = async (payload: Payload, isAdmin = false) => {
  const options = payload.config.custom?.['@seshuk/payload-plugin-openapi']
  if (!options) throw new Error('The OpenAPI plugin is not configured.')
  const document = (await buildOpenApiDocument({ payload, options })) as OpenApiDocument
  return isAdmin ? document : filterUserApiDocument(document)
}
