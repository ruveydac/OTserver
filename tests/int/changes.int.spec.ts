import config from '@/payload.config'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  createLocalReq,
  docAccessOperation,
  getPayload,
  handleEndpoints,
  type Payload,
  type Where,
} from 'payload'
import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { findChangeConflicts } from '@/application/changeScope'
import { Changes } from '@/collections/Changes'
import {
  loadAssetVulnerabilityReviews,
  performVulnerabilityReview,
} from '@/vulnerabilities/reviews'
import { exportVulnerabilityAuditCSV } from '@/collections/VulnerabilityReports'
import { ensureAdminRole } from '@/collections/UserRoles'
import { mcpTools } from '@/mcp/tools'
import ChangeSettingNotice from '@/components/Changes/ChangeSettingNotice'
import type { Change, Site, User } from '@/payload-types'
import { siteTypeID } from '../siteType'

const password = randomUUID()
type Principal = User & { collection: 'users' }

let payload: Payload
let admin: Principal
let writer: Principal
let approver: Principal
let reader: Principal
let cellWriter: Principal
let line: Site
let lineTypeID: string | undefined
let cell: Site
let sibling: Site
let plant: Site
let asset: string
let otherAsset: string
let settingBefore: boolean | null | undefined

async function account(name: string, role: string): Promise<Principal> {
  const user = await payload.create({
    collection: 'users',
    data: { name, email: `${randomUUID()}@example.test`, password, role },
  })
  return { ...user, collection: 'users' }
}

async function siteRole(
  name: string,
  site: Site,
  access: 'read' | 'read-write',
  approveChanges = false,
) {
  const role = await payload.create({
    collection: 'user-roles',
    data: { name, approveChanges, permissions: [{ site: site.id, access }] },
  })
  return account(name, role.id)
}

const draft = (
  data: Partial<Pick<Change, 'site' | 'assets' | 'assignee' | 'status'>> = {},
  user = writer,
) =>
  payload.create({
    collection: 'changes',
    overrideAccess: false,
    user,
    depth: 0,
    data: {
      title: 'Update packaging controls',
      reason: 'Correct label alignment',
      site: line.id,
      status: 'draft',
      ...data,
    },
  })

const edit = (change: Change, data: Partial<Change>, user = writer) =>
  payload.update({
    collection: 'changes',
    overrideAccess: false,
    user,
    id: change.id,
    depth: 0,
    data: { revision: change.revision, ...data },
  })

const plan = (): Partial<Change> => ({
  status: 'review',
  assignee: writer.id,
  plannedStart: new Date(Date.now() - 10 * 60_000).toISOString(),
  plannedEnd: new Date(Date.now() + 30 * 60_000).toISOString(),
  expectedDowntimeMinutes: 0,
  impact: 'Label printer temporarily unavailable.',
  risk: 'low',
  riskReason: 'The rest of the line remains available.',
  implementationPlan: 'Install the approved update.',
  recoveryPlan: 'Restore the previous approved revision.',
  verificationPlan: 'Operator scans a test label.',
})

const setEnabled = (changeManagementEnabled: boolean | null | undefined) =>
  payload.updateGlobal({
    slug: 'application-settings',
    overrideAccess: false,
    user: admin,
    data: { changeManagementEnabled: changeManagementEnabled ?? false },
  })

beforeAll(async () => {
  payload = await getPayload({ config })
  settingBefore = (await payload.findGlobal({ slug: 'application-settings' }))
    .changeManagementEnabled
  admin = await account('Change administrator', (await ensureAdminRole(payload)).id)
  plant = await payload.create({
    collection: 'sites',
    data: { name: 'Change testing plant', type: await siteTypeID(payload, 'site') },
  })
  const lineType = await payload.create({
    collection: 'site-types',
    data: {
      name: 'Packaging line for changes',
      key: 'packaging-line-changes',
      active: true,
      category: 'custom',
      isa95Element: 'production-line',
      blockImports: true,
    },
  })
  lineTypeID = lineType.id
  line = await payload.create({
    collection: 'sites',
    data: { name: 'Packaging line', type: lineType.id, parent: plant.id },
  })
  const cellType = await siteTypeID(payload, 'work-cell')
  cell = await payload.create({
    collection: 'sites',
    data: { name: 'Label cell', type: cellType, parent: line.id },
  })
  sibling = await payload.create({
    collection: 'sites',
    data: { name: 'Seal cell', type: cellType, parent: line.id },
  })
  writer = await siteRole('Packaging technician', line, 'read-write')
  approver = await siteRole('Packaging supervisor', plant, 'read-write', true)
  reader = await siteRole('Packaging viewer', line, 'read')
  cellWriter = await siteRole('Label technician', cell, 'read-write', true)
  const assetClass = (await payload.find({ collection: 'asset-classes', limit: 1 })).docs[0].id
  asset = (
    await payload.create({
      collection: 'assets',
      data: { name: 'Label printer', site: cell.id, assetClass, status: 'unknown' },
    })
  ).id
  otherAsset = (
    await payload.create({
      collection: 'assets',
      data: { name: 'Sealer', site: sibling.id, assetClass, status: 'unknown' },
    })
  ).id
  await setEnabled(true)
})

afterAll(async () => {
  if (admin) await setEnabled(settingBefore)
  if (lineTypeID)
    await payload.update({
      collection: 'site-types',
      id: lineTypeID,
      data: { blockImports: false },
    })
})

describe('production changes', () => {
  it('lets MCP read and edit only permitted change fields with a fresh revision', async () => {
    await setEnabled(true)
    const change = await draft()
    const invoke = async (name: string, args: Record<string, unknown>, user = writer) => {
      const tool = mcpTools.find((entry) => entry.name === name)
      if (!tool) throw new Error(`Missing MCP tool ${name}`)
      const result = await tool.handler(args, await createLocalReq({ user }, payload), undefined)
      return JSON.parse(result.content[0].text)
    }

    expect((await invoke('listChanges', {})).docs.some(({ id }: Change) => id === change.id)).toBe(
      true,
    )
    expect(await invoke('getChange', { changeID: change.id }, reader)).toMatchObject({
      id: change.id,
      revision: 1,
    })
    const updated = await invoke('updateChange', {
      changeID: change.id,
      revision: change.revision,
      data: { title: 'Reviewed packaging plan', risk: 'medium' },
    })
    expect(updated).toMatchObject({ title: 'Reviewed packaging plan', risk: 'medium', revision: 2 })
    await expect(
      invoke('updateChange', {
        changeID: change.id,
        revision: change.revision,
        data: { title: 'Stale plan' },
      }),
    ).rejects.toMatchObject({ status: 409 })
    await expect(
      invoke('updateChange', {
        changeID: change.id,
        revision: updated.revision,
        data: { site: sibling.id },
      }),
    ).rejects.toThrow()
    await expect(
      invoke(
        'updateChange',
        {
          changeID: change.id,
          revision: updated.revision,
          data: { title: 'Unauthorized plan' },
        },
        reader,
      ),
    ).rejects.toMatchObject({ status: 403 })
    await setEnabled(false)
    await expect(invoke('getChange', { changeID: change.id })).rejects.toMatchObject({
      status: 403,
    })
  })

  it('creates one scoped draft Change for a confirmed finding, only while enabled', async () => {
    const cve = 'CVE-2099-8765'
    const review = await payload.create({
      collection: 'asset-vulnerability-reviews',
      data: {
        asset,
        site: cell.id,
        cve,
        status: 'confirmed',
        revision: 1,
        decidedAt: new Date().toISOString(),
        reviewerID: writer.id,
        evidence: {
          match: {
            cve,
            matchedVendor: 'Vendor',
            matchedProduct: 'PLC',
            version: '1.0',
            versionEvidence: 'firmware version',
            constraint: '< 2.0',
          },
        },
      },
    })
    const req = (user = writer) => createLocalReq({ user }, payload)
    const act = (revision: number, user = writer) =>
      req(user).then((request) =>
        performVulnerabilityReview(asset, { cve, action: 'create-change', revision }, request),
      )
    try {
      await expect(act(1, reader)).rejects.toMatchObject({ status: 403 })
      await setEnabled(false)
      await expect(act(1)).rejects.toMatchObject({ status: 403 })
      await setEnabled(true)
      await expect(act(0)).rejects.toMatchObject({ status: 409 })
      const saved = await act(1)
      expect(saved.revision).toBe(2)
      const linked = await payload.findByID({ collection: 'changes', id: String(saved.change) })
      expect(linked).toMatchObject({
        site: cell.id,
        status: 'draft',
        assets: [asset],
      })
      expect((await act(2)).change).toBe(saved.change)
      const resolved = await req().then((request) =>
        performVulnerabilityReview(asset, { cve, action: 'resolve', revision: 2 }, request),
      )
      expect(resolved).toMatchObject({ change: saved.change, revision: 3, status: 'resolved' })
      await expect(
        req().then((request) =>
          performVulnerabilityReview(asset, { cve, action: 'create-change', revision: 3 }, request),
        ),
      ).rejects.toMatchObject({ status: 409 })
      const assetRecord = await payload.findByID({
        collection: 'assets',
        id: asset,
        depth: 0,
        overrideAccess: true,
      })
      const resolvedReviews = await loadAssetVulnerabilityReviews(payload, assetRecord, {
        req: await req(),
      })
      expect(resolvedReviews.resolved).toContainEqual(
        expect.objectContaining({ cve, change: String(saved.change) }),
      )
      const reopened = await req().then((request) =>
        performVulnerabilityReview(asset, { cve, action: 'reopen', revision: 3 }, request),
      )
      expect(reopened).toMatchObject({ change: saved.change, revision: 4, status: 'confirmed' })
      const confirmedReviews = await loadAssetVulnerabilityReviews(payload, assetRecord, {
        req: await req(),
      })
      expect(confirmedReviews.findings).toContainEqual(
        expect.objectContaining({
          match: expect.objectContaining({ cve }),
          change: String(saved.change),
        }),
      )
      const matches = await payload.find({
        collection: 'changes',
        where: { id: { equals: String(saved.change) } },
      })
      expect(matches.totalDocs).toBe(1)
      const audit = await exportVulnerabilityAuditCSV(await req())
      expect(await audit.text()).toContain('create-change')
      expect(
        await payload.findByID({ collection: 'asset-vulnerability-reviews', id: review.id }),
      ).toMatchObject({ change: linked.id })
    } finally {
      await setEnabled(true)
    }
  })

  it('lets a site writer open the native create form before selecting its site', async () => {
    const permissions = await docAccessOperation({
      collection: payload.collections.changes,
      data: { _status: 'draft' },
      req: await createLocalReq({ user: writer }, payload),
    })
    expect(permissions.create).toBe(true)
  })

  it('limits change site and asset choices to the writable site scope', async () => {
    const req = await createLocalReq({ user: writer }, payload)
    const fieldFilter = async (name: string, args: Record<string, unknown>) => {
      const field = Changes.fields.find(
        (candidate) => 'name' in candidate && candidate.name === name,
      )
      if (!field || !('filterOptions' in field) || typeof field.filterOptions !== 'function')
        throw new Error(`Missing ${name} filter`)
      return field.filterOptions(args as never)
    }

    const siteWhere = (await fieldFilter('site', { req })) as Where
    const sites = await payload.find({
      collection: 'sites',
      depth: 0,
      pagination: false,
      overrideAccess: false,
      user: writer,
      where: siteWhere,
    })
    expect(sites.docs.map(({ id }) => id)).toEqual(
      expect.arrayContaining([line.id, cell.id, sibling.id]),
    )
    expect(sites.docs.map(({ id }) => id)).not.toContain(plant.id)
    const adminWhere = (await fieldFilter('site', {
      req: await createLocalReq({ user: admin }, payload),
    })) as Where
    const adminSites = await payload.find({
      collection: 'sites',
      depth: 0,
      pagination: false,
      overrideAccess: false,
      user: admin,
      where: adminWhere,
    })
    expect(adminSites.docs.map(({ id }) => id)).toContain(line.id)

    expect(await fieldFilter('assets', { req, siblingData: {} })).toBe(false)
    const assetWhere = (await fieldFilter('assets', {
      req,
      siblingData: { site: { id: cell.id } },
    })) as Where
    const scopedAssets = await payload.find({
      collection: 'assets',
      depth: 0,
      pagination: false,
      overrideAccess: false,
      user: writer,
      where: assetWhere,
    })
    expect(scopedAssets.docs.map(({ id }) => id)).toContain(asset)
    expect(scopedAssets.docs.map(({ id }) => id)).not.toContain(otherAsset)
  })

  it('shows active-change counts only to administrators', async () => {
    const req = await createLocalReq({ user: admin }, payload)
    const notice = async () => renderToStaticMarkup(await ChangeSettingNotice({ req }))
    expect(await notice()).not.toContain('Scheduled or in progress')

    const submitted = await edit(await draft(), plan())
    await edit(submitted, { status: 'scheduled' }, approver)
    expect(await notice()).toContain('Scheduled or in progress: 1')
  })

  it('uses mapped production sites and validates optional asset links and the assignee', async () => {
    const unlinked = await draft()
    expect(unlinked).toMatchObject({ status: 'draft', requestedBy: writer.id, revision: 1 })
    expect(unlinked.assets).toHaveLength(0)
    expect(unlinked.changeNumber).toMatch(/^CHG-/)
    expect((await draft({ assets: [asset, otherAsset] })).assets).toEqual(
      [asset, otherAsset].sort(),
    )
    await expect(draft({ site: plant.id }, admin)).rejects.toThrow('Select a production line')
    await expect(draft({ site: cell.id, assets: [otherAsset] })).rejects.toThrow(
      'Every linked asset',
    )
    await expect(draft({ assignee: reader.id })).rejects.toThrow('assignee needs write access')
    await expect(draft({}, reader)).rejects.toThrow()
    expect(
      await payload.findByID({
        collection: 'changes',
        id: unlinked.id,
        user: cellWriter,
        overrideAccess: false,
        disableErrors: true,
      }),
    ).toBeNull()
    expect(
      await payload.findByID({
        collection: 'changes',
        id: unlinked.id,
        user: reader,
        overrideAccess: false,
      }),
    ).toMatchObject({ id: unlinked.id })
  })

  it('returns only eligible names and IDs to a site writer through REST', async () => {
    const token = (
      await payload.login({ collection: 'users', data: { email: writer.email, password } })
    ).token
    const options = await handleEndpoints({
      config,
      request: new Request(`http://localhost/api/changes/assignees?site=${line.id}`, {
        headers: { Authorization: `JWT ${token}` },
      }),
    })
    expect(options.status).toBe(200)
    const entries = await options.json()
    expect(entries).toEqual(
      expect.arrayContaining([
        { id: writer.id, name: writer.name },
        { id: approver.id, name: approver.name },
      ]),
    )
    expect(entries.some(({ id }: { id: string }) => id === reader.id || id === cellWriter.id)).toBe(
      false,
    )
    expect(entries.every((entry: object) => Object.keys(entry).length === 2)).toBe(true)
  })

  it('rejects malformed, unauthorized, and non-production assignee lookups', async () => {
    const lookup = async (user: Principal, site: string) => {
      const token = (
        await payload.login({ collection: 'users', data: { email: user.email, password } })
      ).token
      return handleEndpoints({
        config,
        request: new Request(
          `http://localhost/api/changes/assignees?site=${encodeURIComponent(site)}`,
          { headers: { Authorization: `JWT ${token}` } },
        ),
      })
    }

    expect((await lookup(writer, 'not-a-site-id')).status).toBe(400)
    expect((await lookup(reader, line.id)).status).toBe(403)
    expect((await lookup(admin, plant.id)).status).toBe(400)
  })

  it('rejects stale input, invalid transitions, incomplete plans, and unapproved closeout', async () => {
    const change = await draft()
    await expect(
      payload.update({
        collection: 'changes',
        id: change.id,
        user: writer,
        overrideAccess: false,
        data: { title: 'Missing revision' },
      }),
    ).rejects.toThrow('revision is required')
    await expect(draft({ status: 'review' })).rejects.toThrow('start in Draft')
    await expect(edit(change, { status: 'in-progress' })).rejects.toThrow(
      'status allowed from the current stage',
    )
    await expect(edit(change, { title: '   ' })).rejects.toThrow('title and reason')
    await expect(
      edit(change, { plannedStart: '2026-12-10', plannedEnd: '2026-12-09' }),
    ).rejects.toThrow('Planned end must be after planned start')
    await expect(draft({ assets: ['not-an-object-id'] })).rejects.toThrow('Select valid assets')
    await expect(edit(change, { assignee: 'not-a-user-id' })).rejects.toThrow(
      'Select an eligible assignee',
    )
    await expect(
      payload.update({
        collection: 'changes',
        id: change.id,
        user: writer,
        overrideAccess: true,
        data: { revision: change.revision, site: cell.id },
      }),
    ).rejects.toThrow('production site is fixed')

    const incomplete = await draft({ assignee: writer.id })
    await expect(edit(incomplete, { status: 'review' })).rejects.toThrow('Complete the risk')
    const submitted = await edit(await draft(), plan())
    await expect(
      edit(submitted, { status: 'scheduled', impact: 'Change the approved plan.' }),
    ).rejects.toThrow('Save plan edits in Draft')

    const future = await edit(await draft(), {
      ...plan(),
      plannedStart: new Date(Date.now() + 10 * 60_000).toISOString(),
      plannedEnd: new Date(Date.now() + 40 * 60_000).toISOString(),
    })
    const approvedFuture = await edit(future, { status: 'scheduled' }, approver)
    await expect(edit(approvedFuture, { status: 'in-progress' })).rejects.toThrow(
      'Wait until the approved maintenance window starts',
    )
    await edit(
      approvedFuture,
      { status: 'draft', returnReason: 'The maintenance window was postponed.' },
      approver,
    )

    const assignedToCellWriter = await edit(await draft({ site: cell.id }), {
      ...plan(),
      assignee: cellWriter.id,
    })
    const approved = await edit(assignedToCellWriter, { status: 'scheduled' }, approver)
    const started = await edit(approved, { status: 'in-progress' }, cellWriter)
    await expect(
      edit(
        started,
        {
          status: 'closed',
          outcome: 'successful',
          verificationResult: 'Verified by the operator.',
          actualDowntimeMinutes: 0,
        },
        writer,
      ),
    ).rejects.toThrow('Only the assignee or a site approver can close work')
    await edit(
      started,
      {
        status: 'closed',
        outcome: 'successful',
        verificationResult: 'Verified by the assigned operator.',
        actualDowntimeMinutes: 0,
      },
      cellWriter,
    )
  })

  it('requires independent approval, reapproves edited plans, and preserves closure history', async () => {
    const change = await draft({ assets: [asset] })
    await expect(edit(change, { status: 'review' })).rejects.toThrow('Select an assignee')
    const submitted = await edit(change, plan())
    await expect(edit(submitted, { status: 'scheduled' })).rejects.toThrow('site approver')
    const scheduled = await edit(submitted, { status: 'scheduled' }, approver)
    expect(scheduled).toMatchObject({
      approvedBy: approver.id,
      approvedRevision: submitted.revision,
    })
    const replanned = await edit(scheduled, { impact: 'The label cell will pause.' })
    expect(replanned).toMatchObject({ status: 'draft', approvedAt: null })
    await expect(edit(scheduled, { status: 'in-progress' })).rejects.toThrow('Reload')
    const resubmitted = await edit(replanned, { status: 'review' })
    const rescheduled = await edit(resubmitted, { status: 'scheduled' }, approver)
    await expect(edit(rescheduled, { status: 'in-progress' }, approver)).rejects.toThrow(
      'Only the assignee',
    )
    const started = await edit(rescheduled, { status: 'in-progress' })
    expect(started.startedBy).toBe(writer.id)
    await expect(edit(started, { status: 'closed' })).rejects.toThrow('Record the outcome')
    const closed = await edit(started, {
      status: 'closed',
      outcome: 'successful',
      verificationResult: 'Operator verified label readability.',
      actualDowntimeMinutes: 0,
    })
    expect(closed).toMatchObject({ outcome: 'successful', closedBy: writer.id })
    await expect(edit(closed, { title: 'Rewrite history' }, admin)).rejects.toThrow()
    await expect(
      payload.update({
        collection: 'changes',
        id: closed.id,
        user: admin,
        overrideAccess: true,
        data: { revision: closed.revision, title: 'Rewrite closed history' },
      }),
    ).rejects.toThrow('Closed and cancelled changes are read-only')
    const events = await payload.find({
      collection: 'audit-logs',
      overrideAccess: false,
      user: reader,
      depth: 0,
      sort: 'createdAt',
      where: { documentID: { equals: change.id }, targetCollection: { equals: 'changes' } },
    })
    expect(events.docs).toHaveLength(8)
    expect(events.docs.at(-1)).toMatchObject({
      site: line.id,
      actorID: writer.id,
      changes: { status: { before: 'in-progress', after: 'closed' } },
    })
  })

  it('requires inventory reconciliation evidence at closeout when the plan calls for an update', async () => {
    const change = await draft({ assets: [asset] })
    const submitted = await edit(change, { ...plan(), inventoryImpact: 'update-required' })
    const scheduled = await edit(submitted, { status: 'scheduled' }, approver)
    const started = await edit(scheduled, { status: 'in-progress' })
    const closeout = {
      status: 'closed' as const,
      outcome: 'successful' as const,
      verificationResult: 'Work verified.',
      actualDowntimeMinutes: 0,
    }
    await expect(edit(started, closeout)).rejects.toThrow('inventory update or reconciliation')
    const closed = await edit(started, {
      ...closeout,
      inventoryUpdateEvidence: 'Asset record checked against work order 42.',
    })
    expect(closed.inventoryUpdateEvidence).toBe('Asset record checked against work order 42.')
  })

  it('reports permitted overlaps and never leaks sibling changes through the warning', async () => {
    const submitted = await edit(await draft({ site: sibling.id }), plan())
    const scheduled = await edit(submitted, { status: 'scheduled' }, approver)
    const overlap = await edit(await draft({ site: cell.id, assets: [asset] }), plan())
    const window = {
      id: overlap.id,
      site: cell.id,
      plannedStart: overlap.plannedStart!,
      plannedEnd: overlap.plannedEnd!,
    }
    expect(
      (await findChangeConflicts(await createLocalReq({ user: writer }, payload), window)).docs.map(
        ({ id }) => id,
      ),
    ).toContain(scheduled.id)
    expect(
      (await findChangeConflicts(await createLocalReq({ user: cellWriter }, payload), window)).docs,
    ).toHaveLength(0)
  })

  it('does not let competing edits and approval both commit against one revision', async () => {
    const submitted = await edit(await draft(), plan())
    const results = await Promise.allSettled([
      edit(submitted, { status: 'scheduled' }, approver),
      edit(submitted, { impact: 'A different plan.' }),
    ])
    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1)
    const current = await payload.findByID({ collection: 'changes', id: submitted.id })
    expect(current.revision).toBe(submitted.revision! + 1)
  })

  it('serializes creating a change with deleting its target site', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: {
        name: 'Temporary production cell',
        type: await siteTypeID(payload, 'work-cell'),
        parent: line.id,
      },
    })
    const [created, deleted] = await Promise.allSettled([
      draft({ site: site.id }),
      payload.delete({ collection: 'sites', id: site.id, user: admin, overrideAccess: false }),
    ])
    expect([created, deleted].filter(({ status }) => status === 'fulfilled')).toHaveLength(1)
    if (created.status === 'fulfilled') {
      await expect(
        payload.delete({ collection: 'sites', id: site.id, user: admin, overrideAccess: false }),
      ).rejects.toThrow('because it has change records')
    }
  })

  it('requires a separate cancellation reason after a change was returned', async () => {
    const submitted = await edit(await draft(), plan())
    const returned = await edit(
      submitted,
      { status: 'draft', returnReason: 'Review the maintenance window.' },
      approver,
    )
    await expect(edit(returned, { status: 'cancelled' })).rejects.toThrow(
      'Enter a reason for cancelling',
    )
    const cancelled = await edit(returned, {
      status: 'cancelled',
      cancellationReason: 'Update withdrawn.',
    })
    expect(cancelled).toMatchObject({
      status: 'cancelled',
      cancellationReason: 'Update withdrawn.',
    })
    const audit = await payload.find({
      collection: 'audit-logs',
      user: writer,
      overrideAccess: false,
      sort: '-createdAt',
      limit: 1,
      where: { documentID: { equals: cancelled.id }, targetCollection: { equals: 'changes' } },
    })
    expect(audit.docs[0]).toMatchObject({
      changes: { cancellationReason: { after: 'Update withdrawn.' } },
    })
  })

  it('does not render the global active-change count for site-scoped users', async () => {
    const req = await createLocalReq({ user: writer }, payload)
    await expect(ChangeSettingNotice({ req })).resolves.toBeNull()
  })

  it('disables workflow and list access without removing records or their audit trail', async () => {
    const change = await draft()
    await expect(
      payload.updateGlobal({
        slug: 'application-settings',
        data: { changeManagementEnabled: false },
        user: writer,
        overrideAccess: false,
      }),
    ).rejects.toThrow()
    await setEnabled(false)
    try {
      await expect(draft()).rejects.toThrow('Changes are unavailable')
      await expect(edit(change, { title: 'Cannot edit while disabled' })).rejects.toThrow(
        'Changes are unavailable',
      )
      await expect(
        payload.find({ collection: 'changes', user: admin, overrideAccess: false }),
      ).rejects.toThrow()
      expect(
        (
          await payload.find({
            collection: 'audit-logs',
            where: { documentID: { equals: change.id } },
          })
        ).totalDocs,
      ).toBe(1)
    } finally {
      await setEnabled(true)
    }
    expect(
      await payload.findByID({
        collection: 'changes',
        overrideAccess: false,
        user: writer,
        id: change.id,
      }),
    ).toMatchObject({ id: change.id, status: 'draft' })
  })
})
