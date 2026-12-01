import config from '@/payload.config'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  createLocalReq,
  docAccessOperation,
  getPayload,
  handleEndpoints,
  type Payload,
} from 'payload'
import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { findChangeConflicts } from '@/application/changeScope'
import { ensureAdminRole } from '@/collections/UserRoles'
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

const draft = (data: Partial<Pick<Change, 'site' | 'assets' | 'assignee'>> = {}, user = writer) =>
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
  it('lets a site writer open the native create form before selecting its site', async () => {
    const permissions = await docAccessOperation({
      collection: payload.collections.changes,
      data: { _status: 'draft' },
      req: await createLocalReq({ user: writer }, payload),
    })
    expect(permissions.create).toBe(true)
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
