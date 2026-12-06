import type { PayloadRequest } from 'payload'

import type { AssetVulnerabilityReview, Vulnerability } from '../payload-types'
import { reportAssets } from './assets'
import { findAllAssetVulnerabilities } from '../vulnerabilities/match'
import type { VulnerabilityMatch } from '../vulnerabilities/matching'

export async function* vulnerabilityReportRows(
  req: PayloadRequest,
  cutoff: string,
  withRelations = true,
  includePotential = false,
) {
  for await (const { asset, row } of reportAssets(req, cutoff, withRelations)) {
    if (asset.lifecycle === 'merged') continue
    const evaluated = await findAllAssetVulnerabilities(req.payload, asset, { req })
    const matches = new Map(
      evaluated
        .filter((match) => match.confidence !== 'potential')
        .map((match) => [match.cve, match]),
    )
    const reviews = new Map<string, AssetVulnerabilityReview>()
    let reviewAfter: string | undefined
    for (;;) {
      const page = await req.payload.find({
        collection: 'asset-vulnerability-reviews',
        depth: 0,
        limit: 100,
        pagination: false,
        sort: 'id',
        overrideAccess: false,
        req,
        where: {
          and: [
            { asset: { equals: asset.id } },
            ...(reviewAfter ? [{ id: { greater_than: reviewAfter } }] : []),
          ],
        },
      })
      for (const review of page.docs) reviews.set(review.cve, review)
      if (page.docs.length < 100) break
      reviewAfter = page.docs.at(-1)!.id
    }

    const potential = new Map(
      includePotential
        ? evaluated
            .filter((match) => match.confidence === 'potential')
            .filter(({ cve }) => !reviews.has(cve))
            .map((match) => [match.cve, match] as const)
        : [],
    )
    const cves = [...new Set([...matches.keys(), ...potential.keys(), ...reviews.keys()])]
    for (let index = 0; index < cves.length; index += 100) {
      const batch = cves.slice(index, index + 100)
      const details = await req.payload.find({
        collection: 'vulnerabilities',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        req,
        where: { cve: { in: batch } },
      })
      const byCVE = new Map(details.docs.map((detail) => [detail.cve, detail]))
      for (const cve of batch) {
        const review = reviews.get(cve)
        yield {
          asset,
          row,
          cve,
          review,
          match:
            matches.get(cve) ??
            potential.get(cve) ??
            (review?.evidence as { match?: VulnerabilityMatch } | null)?.match,
          currentMatch: matches.has(cve),
          potential: potential.has(cve),
          detail: byCVE.get(cve) as Vulnerability | undefined,
        }
      }
    }
  }
}
