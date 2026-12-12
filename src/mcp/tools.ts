import type { MCPPluginConfig } from '@payloadcms/plugin-mcp'
import { APIError, type PayloadRequest } from 'payload'
import { z } from 'zod'

import { userSuppliedAssetFields } from '../domain/assetFields'
import { idOf, requireWritableAsset } from '../identity/access'
import { performIdentityAction } from '../identity/actions'
import { readAssetVulnerabilities } from '../vulnerabilities/read'
import { performVulnerabilityReview } from '../vulnerabilities/reviews'
import { nvdApplicabilityIncomplete } from '../vulnerabilities/match'

type Tool = NonNullable<NonNullable<MCPPluginConfig['mcp']>['tools']>[number]

const reply = (value: unknown) => ({
  content: [{ type: 'text' as const, text: JSON.stringify(value) }],
})
const requireUser = (req: PayloadRequest) => {
  if (req.user?.collection !== 'users' || req.context.otterScannerID)
    throw new APIError('A user account is required.', 403)
}

const decision = z.enum(['confirmed', 'false-positive', 'not-applicable', 'remediated'])
const finding = z.object({
  assetID: z.string().min(1),
  cveId: z.string().regex(/^CVE-\d{4}-\d{4,19}$/),
  revision: z.number().int().nonnegative(),
})
const rationale = z.string().trim().min(1).max(4000)

const updateFinding = async (
  item: z.infer<typeof finding>,
  status: z.infer<typeof decision>,
  reason: string,
  req: PayloadRequest,
) => {
  requireUser(req)
  const action =
    status === 'confirmed' ? 'confirm' : status === 'remediated' ? 'resolve' : 'dismiss'
  const review = await performVulnerabilityReview(
    item.assetID,
    {
      action,
      cve: item.cveId,
      revision: item.revision,
      rationale: reason,
      ...(action === 'dismiss' ? { disposition: status } : {}),
    },
    req,
  )
  return {
    assetID: item.assetID,
    cveId: item.cveId,
    status: review.status,
    disposition: review.disposition,
    revision: review.revision,
    reviewerName: review.reviewerName,
    rationale: review.rationale,
  }
}

const changeFields = z
  .object({
    title: z.string().max(200).optional(),
    reason: z.string().max(4000).optional(),
    assets: z.array(z.string()).optional(),
    assignee: z.string().nullable().optional(),
    status: z
      .enum(['draft', 'review', 'scheduled', 'in-progress', 'closed', 'cancelled'])
      .optional(),
    returnReason: z.string().max(4000).nullable().optional(),
    cancellationReason: z.string().max(4000).nullable().optional(),
    plannedStart: z.string().nullable().optional(),
    plannedEnd: z.string().nullable().optional(),
    expectedDowntimeMinutes: z.number().int().nonnegative().nullable().optional(),
    impact: z.string().max(4000).nullable().optional(),
    inventoryImpact: z.enum(['none', 'update-required']).nullable().optional(),
    risk: z.enum(['low', 'medium', 'high']).nullable().optional(),
    riskReason: z.string().max(4000).nullable().optional(),
    implementationPlan: z.string().max(8000).nullable().optional(),
    recoveryPlan: z.string().max(8000).nullable().optional(),
    verificationPlan: z.string().max(8000).nullable().optional(),
    outcome: z.enum(['successful', 'rolled-back', 'failed']).nullable().optional(),
    actualDowntimeMinutes: z.number().int().nonnegative().nullable().optional(),
    verificationResult: z.string().max(8000).nullable().optional(),
    inventoryUpdateEvidence: z.string().max(4000).nullable().optional(),
  })
  .strict()

const assetFields = new Set([
  'name',
  'description',
  'assetClass',
  'purdueLevels',
  'vendor',
  'model',
  'serialNumber',
  'firmwareVersion',
  'hardwareVersion',
  'operatingSystem',
  'status',
  'catalogNumber',
  'partNumber',
  'orderNumber',
  'productFamily',
  'softwareVersion',
  'versionComponent',
  'physicalKind',
  'baselined',
  'customFields',
  ...userSuppliedAssetFields.map(({ name }) => name),
])

export const mcpTools: Tool[] = [
  {
    name: 'listFindingTypes',
    description: 'List accepted finding decisions and their OTserver review transitions.',
    parameters: {},
    handler: async (_args, req) => {
      requireUser(req)
      return reply({
        statuses: {
          confirmed: 'Confirm an unreviewed match.',
          'false-positive': 'Dismiss an unreviewed match as a wrong match.',
          'not-applicable': 'Dismiss an unreviewed match as not applicable.',
          remediated: 'Resolve a previously confirmed match after human verification.',
        },
        reviewerName: 'Taken from the authenticated key owner, not supplied by the client.',
        revision: 'Use 0 for an unreviewed match; use its current revision for a transition.',
        rationale: 'Required for MCP decisions; recorded in the review and audit history.',
      })
    },
  },
  {
    name: 'updateFindingStatus',
    description:
      'Review one asset/CVE finding. Supply its current revision and rationale; reviewer is the authenticated user.',
    parameters: { ...finding.shape, status: decision, rationale },
    handler: async (args, req) => {
      const {
        status,
        rationale: reason,
        ...item
      } = z.object({ ...finding.shape, status: decision, rationale }).parse(args)
      return reply(await updateFinding(item, status, reason, req))
    },
  },
  {
    name: 'bulkUpdateFindings',
    description:
      'Review up to 100 asset/CVE findings with one decision and rationale. Each result reports success or failure; earlier successes are not rolled back.',
    parameters: {
      findings: z.array(finding).min(1).max(100),
      status: decision,
      rationale,
    },
    handler: async (args, req) => {
      const input = z
        .object({
          findings: z.array(finding).min(1).max(100),
          status: decision,
          rationale,
        })
        .parse(args)
      requireUser(req)
      if (
        new Set(input.findings.map(({ assetID, cveId }) => `${assetID}:${cveId}`)).size !==
        input.findings.length
      )
        throw new APIError('Duplicate asset/CVE findings are not allowed.', 400)
      const results = []
      for (const item of input.findings) {
        try {
          results.push({
            ...(await updateFinding(item, input.status, input.rationale, req)),
            ok: true,
          })
        } catch (error) {
          results.push({
            assetID: item.assetID,
            cveId: item.cveId,
            ok: false,
            error:
              error instanceof APIError ? error.message : 'Review failed. Check the server logs.',
          })
        }
      }
      return reply({ results })
    },
  },
  {
    name: 'getCveDetails',
    description:
      'Read the imported CVE description, affected versions, and publisher references. References are source links, not guaranteed remediation links.',
    parameters: { cveId: finding.shape.cveId },
    handler: async ({ cveId }, req) => {
      requireUser(req)
      const { docs } = await req.payload.find({
        collection: 'vulnerabilities',
        where: { cve: { equals: z.string().parse(cveId) } },
        limit: 1,
        depth: 0,
        overrideAccess: false,
        req,
        select: {
          cve: true,
          description: true,
          affected: true,
          references: true,
          cvssScore: true,
          cvssSeverity: true,
          kevRequiredAction: true,
          kevDueDate: true,
        },
      })
      if (!docs[0]) throw new APIError('CVE not found in the local catalog.', 404)
      return reply(docs[0])
    },
  },
  {
    name: 'getVulnerabilitySummary',
    description:
      'Count accessible active assets and open findings. Rank by stored count, or by known exploitation and CVSS severity within the top candidates by count; a partial response is labeled.',
    parameters: {
      topN: z.number().int().min(1).max(50).optional(),
      sortBy: z.enum(['count', 'severity']).optional(),
    },
    handler: async ({ topN, sortBy }, req) => {
      requireUser(req)
      const limit = topN === undefined ? 10 : z.number().int().min(1).max(50).parse(topN)
      const ranking = sortBy === undefined ? 'count' : z.enum(['count', 'severity']).parse(sortBy)
      const top: { assetID: string; name: string; site: string; open: number }[] = []
      const assetIDs: string[] = []
      let totalOpen = 0
      let candidates = 0
      let after: string | undefined
      let partial = false
      // shortcut: at most 5,000 accessible assets, use a reporting job if larger inventories need exact totals.
      while (assetIDs.length < 5000) {
        const page = await req.payload.find({
          collection: 'assets',
          depth: 0,
          limit: 100,
          sort: 'id',
          pagination: false,
          overrideAccess: false,
          req,
          select: { name: true, site: true, vulnerabilityCount: true },
          where: {
            and: [
              { lifecycle: { equals: 'active' } },
              ...(after ? [{ id: { greater_than: after } }] : []),
            ],
          },
        })
        for (const asset of page.docs) {
          assetIDs.push(asset.id)
          const open = asset.vulnerabilityCount || 0
          totalOpen += open
          if (open) {
            candidates++
            top.push({ assetID: asset.id, name: asset.name, site: idOf(asset.site), open })
            top.sort((a, b) => b.open - a.open || a.assetID.localeCompare(b.assetID))
            if (top.length > limit) top.pop()
          }
        }
        if (page.docs.length < 100) break
        after = page.docs.at(-1)!.id
        if (assetIDs.length === 5000) partial = true
      }
      const byStatus: Record<string, number> = {
        unconfirmed: 0,
        confirmed: 0,
        'false-positive': 0,
        'not-applicable': 0,
        dismissed: 0,
        remediated: 0,
      }
      const confirmedByAsset = new Map<string, number>()
      for (let i = 0; i < assetIDs.length; i += 100) {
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
            select: { asset: true, status: true, disposition: true },
            where: {
              and: [
                { asset: { in: assetIDs.slice(i, i + 100) } },
                ...(reviewAfter ? [{ id: { greater_than: reviewAfter } }] : []),
              ],
            },
          })
          for (const review of page.docs) {
            const key =
              review.status === 'resolved'
                ? 'remediated'
                : review.status === 'dismissed'
                  ? review.disposition || 'dismissed'
                  : 'confirmed'
            byStatus[key]++
            if (review.status === 'confirmed') {
              const assetID = idOf(review.asset)
              confirmedByAsset.set(assetID, (confirmedByAsset.get(assetID) ?? 0) + 1)
            }
          }
          if (page.docs.length < 100) break
          reviewAfter = page.docs.at(-1)!.id
        }
      }
      byStatus.unconfirmed = Math.max(0, totalOpen - byStatus.confirmed)
      const ranked = []
      for (const asset of top) {
        const { findings } = await readAssetVulnerabilities(asset.assetID, req)
        const severities: Record<string, number> = {}
        for (const { match } of findings) {
          const severity = match.cvssSeverity || 'unknown'
          severities[severity] = (severities[severity] || 0) + 1
        }
        ranked.push({
          ...asset,
          confirmedOpen: confirmedByAsset.get(asset.assetID) ?? 0,
          severities,
          knownExploited: findings.some(({ match }) => match.knownExploited),
          highestCvssScore:
            findings.reduce((score, { match }) => Math.max(score, match.cvssScore ?? 0), 0) || null,
        })
      }
      if (ranking === 'severity')
        ranked.sort(
          (a, b) =>
            Number(b.knownExploited) - Number(a.knownExploited) ||
            b.confirmedOpen - a.confirmedOpen ||
            (b.highestCvssScore ?? 0) - (a.highestCvssScore ?? 0) ||
            b.open - a.open,
        )
      const applicabilityIncomplete = await nvdApplicabilityIncomplete(req.payload, req)
      return reply({
        assets: assetIDs.length,
        totalOpen,
        byStatus,
        applicabilityIncomplete,
        rankedBy: ranking,
        top: ranked.slice(0, limit),
        // Severity ranking only evaluates the count-ranked candidates we enrich.
        partial:
          partial || applicabilityIncomplete || (ranking === 'severity' && candidates > limit),
      })
    },
  },
  {
    name: 'updateAsset',
    description:
      'Update editable asset fields. A site change must be made alone and uses the audited identity transfer action.',
    parameters: {
      assetID: z.string().min(1),
      data: z.record(z.string(), z.unknown()),
      reason: z.string().trim().min(1).max(2000).optional(),
    },
    handler: async ({ assetID, data, reason }, req) => {
      requireUser(req)
      const id = z.string().min(1).parse(assetID)
      const fields = z.record(z.string(), z.unknown()).parse(data)
      if (!Object.keys(fields).length) throw new APIError('Supply fields to update.', 400)
      if ('site' in fields) {
        if (Object.keys(fields).length !== 1 || typeof fields.site !== 'string')
          throw new APIError('Transfer the asset site in a separate call.', 400)
        return reply(
          await performIdentityAction(
            id,
            {
              action: 'transfer',
              site: fields.site,
              reason: z.string().trim().min(1).max(2000).parse(reason),
            },
            req,
          ),
        )
      }
      const unknown = Object.keys(fields).filter((key) => !assetFields.has(key))
      if (unknown.length)
        throw new APIError(`Fields cannot be edited through MCP: ${unknown.join(', ')}`, 400)
      await requireWritableAsset(id, req)
      return reply(
        await req.payload.update({
          collection: 'assets',
          id,
          data: fields,
          depth: 0,
          overrideAccess: false,
          req,
        }),
      )
    },
  },
  ...(['add', 'remove'] as const).map((action): Tool => ({
    name: action === 'add' ? 'addTags' : 'removeTags',
    description: `${action === 'add' ? 'Add' : 'Remove'} existing manual tags on an accessible asset by tag ID or exact name.`,
    parameters: {
      assetID: z.string().min(1),
      tagIDs: z.array(z.string().min(1)).max(100).optional(),
      tagNames: z.array(z.string().min(1)).max(100).optional(),
    },
    handler: async ({ assetID, tagIDs, tagNames }, req) => {
      requireUser(req)
      const id = z.string().min(1).parse(assetID)
      const tags = z
        .array(z.string().min(1))
        .max(100)
        .parse(tagIDs ?? [])
      const names = z
        .array(z.string().min(1))
        .max(100)
        .parse(tagNames ?? [])
      if ((!tags.length && !names.length) || tags.length + names.length > 100)
        throw new APIError('Select up to 100 existing manual tags.', 400)
      const asset = await requireWritableAsset(id, req)
      if (names.length) {
        const found = await req.payload.find({
          collection: 'tags',
          depth: 0,
          limit: 100,
          pagination: false,
          where: { name: { in: names } },
          select: { name: true, manual: true },
          overrideAccess: false,
          req,
        })
        if (names.some((name) => !found.docs.some((tag) => tag.name === name && tag.manual)))
          throw new APIError('Every named tag must already exist and be manual.', 400)
        tags.push(...found.docs.map(({ id }) => id))
      }
      const current = (asset.manualTags || []).map(idOf)
      const next =
        action === 'add'
          ? [...new Set([...current, ...tags])]
          : current.filter((tag) => !tags.includes(tag))
      if (next.length === current.length && next.every((tag, index) => tag === current[index]))
        return reply({ assetID: id, manualTags: current })
      const updated = await req.payload.update({
        collection: 'assets',
        id,
        data: { manualTags: next },
        depth: 0,
        overrideAccess: false,
        req,
      })
      return reply({ assetID: id, manualTags: updated.manualTags })
    },
  })),
  {
    name: 'deleteAsset',
    description: 'Move one accessible asset to Trash. Never permanently delete it.',
    parameters: { assetID: z.string().min(1) },
    handler: async ({ assetID }, req) => {
      requireUser(req)
      const id = z.string().min(1).parse(assetID)
      await requireWritableAsset(id, req)
      const asset = await req.payload.update({
        collection: 'assets',
        id,
        data: { deletedAt: new Date().toISOString() },
        overrideAccess: false,
        req,
        depth: 0,
      })
      return reply({ assetID: asset.id, deletedAt: asset.deletedAt })
    },
  },
  {
    name: 'listScanners',
    description:
      'List accessible Otter scanners and configurations without credentials (requires Otter Config permission).',
    parameters: { page: z.number().int().min(1).optional() },
    handler: async ({ page }, req) => {
      requireUser(req)
      const currentPage = page === undefined ? 1 : z.number().int().min(1).parse(page)
      const scanners = await req.payload.find({
        collection: 'otter-scanners',
        depth: 0,
        limit: 100,
        page: currentPage,
        overrideAccess: false,
        req,
        select: {
          name: true,
          site: true,
          enabled: true,
          version: true,
          lastSeenAt: true,
          buildTarget: true,
        },
      })
      const configurations = await req.payload.find({
        collection: 'otter-profiles',
        depth: 0,
        limit: 100,
        page: currentPage,
        overrideAccess: false,
        req,
        select: { name: true, site: true, scanner: true, credentialsConfigured: true },
      })
      return reply({
        page: currentPage,
        scanners: scanners.docs,
        configurations: configurations.docs,
        hasMore: scanners.hasNextPage || configurations.hasNextPage,
      })
    },
  },
  {
    name: 'listOtterVersions',
    description:
      'List signed Otter release versions available to administrators for managed updates.',
    parameters: { page: z.number().int().min(1).optional() },
    handler: async ({ page }, req) => {
      requireUser(req)
      const result = await req.payload.find({
        collection: 'otter-releases',
        depth: 0,
        limit: 100,
        page: page === undefined ? 1 : z.number().int().min(1).parse(page),
        sort: '-createdAt',
        overrideAccess: false,
        req,
        select: { version: true, target: true, filesize: true, binaryDigest: true },
      })
      return reply({ versions: result.docs, hasMore: result.hasNextPage })
    },
  },
  {
    name: 'listChanges',
    description: 'List site-accessible change records when change management is enabled.',
    parameters: { page: z.number().int().min(1).optional() },
    handler: async ({ page }, req) => {
      requireUser(req)
      return reply(
        await req.payload.find({
          collection: 'changes',
          depth: 0,
          limit: 50,
          page: page === undefined ? 1 : z.number().int().min(1).parse(page),
          overrideAccess: false,
          req,
        }),
      )
    },
  },
  {
    name: 'getChange',
    description: 'Read a site-accessible change record when change management is enabled.',
    parameters: { changeID: z.string().min(1) },
    handler: async ({ changeID }, req) => {
      requireUser(req)
      return reply(
        await req.payload.findByID({
          collection: 'changes',
          id: z.string().min(1).parse(changeID),
          depth: 0,
          overrideAccess: false,
          req,
        }),
      )
    },
  },
  {
    name: 'updateChange',
    description:
      'Edit a change using its current revision. All operator-editable plan, transition, and closeout fields are supported; server-owned fields and site cannot be changed.',
    parameters: {
      changeID: z.string().min(1),
      revision: z.number().int().positive(),
      data: changeFields,
    },
    handler: async ({ changeID, revision, data }, req) => {
      requireUser(req)
      const fields = changeFields.parse(data)
      if (!Object.keys(fields).length) throw new APIError('Supply change fields.', 400)
      return reply(
        await req.payload.update({
          collection: 'changes',
          id: z.string().min(1).parse(changeID),
          depth: 0,
          data: { ...fields, revision: z.number().int().positive().parse(revision) },
          overrideAccess: false,
          req,
        }),
      )
    },
  },
]
