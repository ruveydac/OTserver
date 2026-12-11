import { randomBytes } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import {
  APIError,
  validations,
  type Access,
  type CollectionBeforeChangeHook,
  type CollectionBeforeOperationHook,
  type CollectionConfig,
  type FilterOptions,
  type RelationshipFieldValidation,
} from 'payload'
import {
  canCreateSiteDocument,
  canReadSiteDocuments,
  canWriteSiteDocuments,
  filterWritableSites,
  getAuthorization,
  getSiteAndDescendantIDs,
  relationshipID,
} from '../access/authorization'
import {
  assertChangeTarget,
  assertWritableChangeSite,
  canUseChanges,
  changeAssigneeOptions,
  changeTargetWhere,
  eligibleChangeAssignees,
  lockChangeTarget,
} from '../application/changeScope'
import { changeStatuses, changeTransitions, type ChangeStatus } from '../domain/changes'

const gate =
  (access: Access): Access =>
  async (args) =>
    (await canUseChanges(args.req)) && (await access(args))

// Payload checks create-form access before the operator has picked a site.
const createAccess: Access = (args) =>
  canCreateSiteDocument({ ...args, data: args.data?.site == null ? undefined : args.data })

const writeAccess: Access = async (args) => {
  const scope = await canWriteSiteDocuments(args)
  if (scope === false) return false
  const editable = { status: { not_in: ['closed', 'cancelled'] } }
  return scope === true ? editable : { and: [scope, editable] }
}

const guardChangeWrite: CollectionBeforeOperationHook = async ({ args, operation, req }) => {
  if (operation === 'delete') throw new APIError('Change records are retained permanently.', 403)
  if (operation !== 'create' && operation !== 'update') return args
  if (!(await canUseChanges(req))) throw new APIError('Changes are unavailable.', 403)
  if (!(await req.transactionID))
    throw new APIError('Change writes require a database transaction.', 503)
  // Audit hooks must see the full saved record even when an API client asks for selected fields.
  if ('select' in args) args.select = undefined
  if (operation === 'update') {
    if (!('id' in args) || !args.id) throw new APIError('Edit one change at a time.', 400)
    if (
      !('data' in args) ||
      !args.data ||
      !('revision' in args.data) ||
      !Number.isSafeInteger(args.data.revision)
    )
      throw new APIError('Reload the change before saving. Its revision is required.', 409)
  }
  return args
}

const filterChangeSites: FilterOptions = async ({ req }) => {
  const scope = await filterWritableSites({ req })
  return scope === true ? changeTargetWhere : { and: [scope, changeTargetWhere] }
}

const filterChangeAssets: FilterOptions = async ({ req, siblingData }) => {
  const site = relationshipID((siblingData as { site?: unknown } | undefined)?.site)
  if (!site) return false
  return { site: { in: await getSiteAndDescendantIDs([site], req) } }
}

// The write hook validates new links. Existing links must survive asset transfers and deletion.
const validateChangeRelationship: RelationshipFieldValidation = (value, options) =>
  validations.relationship(value, { ...options, filterOptions: undefined })

const planTextFields = [
  'impact',
  'riskReason',
  'implementationPlan',
  'recoveryPlan',
  'verificationPlan',
] as const
const planFields = [
  'title',
  'reason',
  'assignee',
  'risk',
  'plannedStart',
  'plannedEnd',
  'expectedDowntimeMinutes',
  'inventoryImpact',
  ...planTextFields,
] as const
const outcomes = [
  { value: 'successful', label: 'Successful' },
  { value: 'rolled-back', label: 'Rolled back' },
  { value: 'failed', label: 'Failed' },
]
const resultFields = [
  'outcome',
  'actualDowntimeMinutes',
  'verificationResult',
  'inventoryUpdateEvidence',
] as const
const trackedFields = [
  'approvedBy',
  'approvedAt',
  'approvedRevision',
  'startedBy',
  'startedAt',
  'closedBy',
  'closedAt',
] as const

const text = (value: unknown) => (typeof value === 'string' ? value.trim() : '')
const date = (value: unknown) => (typeof value === 'string' ? Date.parse(value) : NaN)
const minutes = (value: unknown) =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const validID = (value: unknown) => typeof value === 'string' && /^[a-f\d]{24}$/i.test(value)

const updateChange: CollectionBeforeChangeHook = async ({ data, originalDoc, operation, req }) => {
  const previous = operation === 'update' ? originalDoc : undefined
  if (req.user?.collection !== 'users') throw new APIError('Changes require a user account.', 403)
  const actor = String(req.user.id)
  const site = String(relationshipID(data.site))
  if (!validID(site)) throw new APIError('Select a production line or cell.', 400)
  await assertWritableChangeSite(req, site)
  if (previous && site !== String(relationshipID(previous.site)))
    throw new APIError(
      'The production site is fixed. Create a new change for a different site.',
      400,
    )
  if (previous && data.revision !== previous.revision)
    throw new APIError('This change was updated. Reload it before saving.', 409)

  const from: ChangeStatus = previous?.status ?? 'draft'
  let to: ChangeStatus = data.status ?? from
  if (!Object.hasOwn(changeTransitions, to) || (!previous && to !== 'draft'))
    throw new APIError('New changes must start in Draft.', 400)
  if (previous && !changeTransitions[from].length)
    throw new APIError('Closed and cancelled changes are read-only.', 409)
  if (to !== from && !changeTransitions[from].includes(to))
    throw new APIError('Select a status allowed from the current stage.', 409)

  for (const field of [
    'title',
    'reason',
    'assignee',
    'returnReason',
    'cancellationReason',
    'verificationResult',
    'inventoryUpdateEvidence',
    ...planTextFields,
  ])
    data[field] = text(data[field]) || null
  if (!data.title || !data.reason)
    throw new APIError('Enter a title and reason for the change.', 400)
  for (const field of ['plannedStart', 'plannedEnd']) {
    if (data[field] == null) continue
    const parsed = date(data[field])
    if (!Number.isFinite(parsed)) throw new APIError('Enter valid planned dates.', 400)
    data[field] = new Date(parsed).toISOString()
  }
  if (data.plannedStart && data.plannedEnd && date(data.plannedStart) >= date(data.plannedEnd))
    throw new APIError('Planned end must be after planned start.', 400)

  const rawAssets = data.assets ?? []
  if (!Array.isArray(rawAssets) || rawAssets.some((id) => !validID(id)))
    throw new APIError('Select valid assets.', 400)
  data.assets = [...new Set<string>(rawAssets)].sort()
  const previousAssets = ((previous?.assets ?? []) as string[]).slice().sort()
  const assetsChanged = !isDeepStrictEqual(data.assets, previousAssets)
  const assigneeChanged = (previous?.assignee || null) !== data.assignee
  const planChanged =
    previous &&
    (assetsChanged ||
      planFields.some((field) => (data[field] ?? null) !== (previous[field] ?? null)))
  const requestedStatus = to
  const returnReason = data.returnReason
  const cancellationReason = data.cancellationReason
  data.returnReason = previous?.returnReason ?? null
  data.cancellationReason = null
  if (planChanged && from !== 'draft') {
    if ((from !== 'review' && from !== 'scheduled') || (to !== from && to !== 'draft'))
      throw new APIError('Save plan edits in Draft and submit them for approval again.', 409)
    if (to === from) {
      to = 'draft'
      data.returnReason = 'The plan changed and needs a new approval.'
    }
  }
  if (requestedStatus !== from && requestedStatus === 'draft') {
    if (!returnReason) throw new APIError('Enter a reason for returning the change to Draft.', 400)
    data.returnReason = returnReason
  }
  if (requestedStatus === 'cancelled') {
    if (!cancellationReason) throw new APIError('Enter a reason for cancelling the change.', 400)
    data.cancellationReason = cancellationReason
  }

  const entering = to !== from
  const checkPlan = entering && ['review', 'scheduled', 'in-progress'].includes(to)
  if (!previous || checkPlan) await assertChangeTarget(req, site)
  if (!previous) await lockChangeTarget(req, site)
  if (data.assets.length && (assetsChanged || checkPlan)) {
    const scope = await getSiteAndDescendantIDs([site], req)
    const { totalDocs } = await req.payload.count({
      collection: 'assets',
      req,
      overrideAccess: false,
      where: { id: { in: data.assets }, site: { in: scope } },
    })
    if (totalDocs !== data.assets.length)
      throw new APIError(
        'Every linked asset must be available within the selected site or its descendants.',
        400,
      )
  }
  data.assigneeName = previous?.assigneeName ?? null
  if (assigneeChanged || checkPlan) {
    if (checkPlan && !data.assignee) throw new APIError('Select an assignee first.', 400)
    if (data.assignee && !validID(data.assignee))
      throw new APIError('Select an eligible assignee.', 400)
    const assignee = data.assignee
      ? (await eligibleChangeAssignees(req, site, data.assignee))[0]
      : undefined
    if (data.assignee && !assignee)
      throw new APIError('The assignee needs write access to this site.', 400)
    data.assigneeName = assignee?.name ?? null
  }
  const now = new Date()
  if (checkPlan) {
    if (
      !data.plannedStart ||
      !data.plannedEnd ||
      date(data.plannedEnd) <= now.getTime() ||
      !minutes(data.expectedDowntimeMinutes) ||
      !['low', 'medium', 'high'].includes(data.risk) ||
      planTextFields.some((field) => !data[field])
    ) {
      throw new APIError(
        'Complete the risk, impact, downtime, plans, and a maintenance window that has not ended.',
        400,
      )
    }
  }

  const authorization = await getAuthorization(req)
  data.changeNumber =
    previous?.changeNumber ?? `CHG-${randomBytes(6).toString('hex').toUpperCase()}`
  data.requestedBy = previous?.requestedBy ?? actor
  data.requestedByName =
    previous?.requestedByName ?? (text(req.user.name) || `User ${actor.slice(-6)}`)
  data.revision = (previous?.revision ?? 0) + 1
  for (const field of trackedFields) data[field] = previous?.[field] ?? null

  if (entering && to === 'draft') {
    data.approvedBy = data.approvedAt = data.approvedRevision = null
  }
  if (entering && to === 'review') data.returnReason = null
  if (entering && to === 'scheduled') {
    if (!authorization.canApproveChanges || actor === data.requestedBy || actor === data.assignee)
      throw new APIError(
        'Approval requires a site approver other than the requester or assignee.',
        403,
      )
    data.approvedBy = actor
    data.approvedAt = now.toISOString()
    data.approvedRevision = previous.revision
  }
  if (entering && to === 'in-progress') {
    if (actor !== data.assignee) throw new APIError('Only the assignee can start work.', 403)
    if (date(data.plannedStart) > now.getTime())
      throw new APIError('Wait until the approved maintenance window starts.', 409)
    data.startedBy = actor
    data.startedAt = now.toISOString()
  }
  if (entering && to === 'closed') {
    if (actor !== data.assignee && !authorization.canApproveChanges)
      throw new APIError('Only the assignee or a site approver can close work.', 403)
    if (
      !outcomes.some(({ value }) => value === data.outcome) ||
      !minutes(data.actualDowntimeMinutes) ||
      !data.verificationResult
    )
      throw new APIError('Record the outcome, actual downtime, and verification result.', 400)
    if (data.inventoryImpact === 'update-required' && !data.inventoryUpdateEvidence)
      throw new APIError('Record the inventory update or reconciliation reference.', 400)
    data.closedBy = actor
    data.closedAt = now.toISOString()
  } else {
    for (const field of resultFields) data[field] = null
  }
  data.status = to
  return data
}

export const Changes: CollectionConfig = {
  slug: 'changes',
  labels: { singular: 'Change', plural: 'Changes' },
  access: {
    create: gate(createAccess),
    read: gate(canReadSiteDocuments),
    update: gate(writeAccess),
    delete: () => false,
  },
  admin: {
    group: 'Service management',
    useAsTitle: 'title',
    description: 'Plan, approve, and record work on production lines and cells.',
    defaultColumns: ['changeNumber', 'title', 'site', 'status', 'assigneeName', 'plannedStart'],
    listSearchableFields: ['changeNumber', 'title'],
    components: { beforeListTable: ['@/components/Changes/ChangeListFilters'] },
  },
  defaultSort: '-updatedAt',
  disableBulkEdit: true,
  disableBulkDelete: true,
  disableDuplicate: true,
  // Reviewers and assignees can hand off the record immediately; stale saves still fail.
  lockDocuments: false,
  endpoints: [
    {
      path: '/assignees',
      method: 'get',
      handler: changeAssigneeOptions,
      custom: {
        openapi: {
          summary: 'List eligible change assignees for a site',
          description:
            'Returns users who can be assigned to a change in the given production line or cell. Change management must be enabled and the site must be writable by the caller.',
          security: [{ PayloadToken: [] }],
          parameters: [
            {
              name: 'site',
              in: 'query',
              required: true,
              schema: { type: 'string' },
              description: 'Site ID (24-hex) of the production line or cell',
            },
          ],
          responses: {
            '200': { description: 'Array of {id,name}' },
            '400': { description: 'Missing or invalid site parameter' },
            '403': { description: 'Change management disabled or no site write access' },
          },
        },
      },
    },
  ],
  hooks: { beforeOperation: [guardChangeWrite], beforeChange: [updateChange] },
  fields: [
    { name: 'title', type: 'text', required: true, maxLength: 200 },
    { name: 'reason', type: 'textarea', required: true, maxLength: 4000 },
    {
      name: 'site',
      label: 'Production line or cell',
      type: 'relationship',
      relationTo: 'sites',
      maxDepth: 0,
      required: true,
      filterOptions: filterChangeSites,
      validate: validateChangeRelationship,
      access: { update: () => false },
      admin: {
        allowCreate: false,
        allowEdit: false,
        description: 'This site sets the scope for the life of the record.',
      },
    },
    {
      name: 'assets',
      type: 'relationship',
      relationTo: 'assets',
      hasMany: true,
      maxDepth: 0,
      index: true,
      filterOptions: filterChangeAssets,
      validate: validateChangeRelationship,
      admin: { allowCreate: false, allowEdit: false },
    },
    {
      name: 'assignee',
      type: 'text',
      index: true,
      admin: { components: { Field: '@/components/Changes/ChangeAssigneeField' } },
    },
    {
      name: 'status',
      type: 'select',
      required: true,
      defaultValue: 'draft',
      options: [...changeStatuses],
      admin: {
        components: { Field: '@/components/Changes/ChangeStatusField' },
        description:
          'Select the next stage and save. Changing a submitted or scheduled plan returns it to Draft.',
      },
    },
    {
      name: 'returnReason',
      label: 'Reason for returning to draft',
      type: 'textarea',
      maxLength: 4000,
      admin: {
        condition: (data) => data.status === 'draft',
        description: 'Required when returning a submitted change to Draft.',
      },
    },
    {
      name: 'cancellationReason',
      type: 'textarea',
      maxLength: 4000,
      admin: { condition: (data) => data.status === 'cancelled' },
    },
    {
      type: 'row',
      fields: [
        { name: 'plannedStart', type: 'date', admin: { date: { pickerAppearance: 'dayAndTime' } } },
        { name: 'plannedEnd', type: 'date', admin: { date: { pickerAppearance: 'dayAndTime' } } },
        {
          name: 'expectedDowntimeMinutes',
          type: 'number',
          label: 'Expected downtime (minutes)',
          min: 0,
        },
      ],
    },
    { name: 'impact', type: 'textarea', label: 'Production impact', maxLength: 4000 },
    {
      name: 'inventoryImpact',
      label: 'Inventory impact',
      type: 'select',
      options: [
        { label: 'No inventory change expected', value: 'none' },
        { label: 'Inventory update required', value: 'update-required' },
      ],
      admin: {
        description:
          'Record whether this work changes the inventory. Existing plans may leave this unset.',
      },
    },
    {
      name: 'risk',
      type: 'select',
      options: [
        { label: 'Low', value: 'low' },
        { label: 'Medium', value: 'medium' },
        { label: 'High', value: 'high' },
      ],
    },
    { name: 'riskReason', label: 'Risk explanation', type: 'textarea', maxLength: 4000 },
    { name: 'implementationPlan', type: 'textarea', maxLength: 8000 },
    { name: 'recoveryPlan', label: 'Rollback or recovery plan', type: 'textarea', maxLength: 8000 },
    {
      name: 'verificationPlan',
      label: 'Return-to-production check',
      type: 'textarea',
      maxLength: 8000,
    },
    {
      type: 'collapsible',
      label: 'Closeout',
      admin: { condition: (data) => data.status === 'closed' },
      fields: [
        { name: 'outcome', type: 'select', options: outcomes },
        {
          name: 'actualDowntimeMinutes',
          type: 'number',
          label: 'Actual downtime (minutes)',
          min: 0,
        },
        { name: 'verificationResult', type: 'textarea', maxLength: 8000 },
        {
          name: 'inventoryUpdateEvidence',
          label: 'Inventory update or reconciliation reference',
          type: 'textarea',
          maxLength: 4000,
          admin: {
            description: 'Required on closeout when an inventory update was planned.',
          },
        },
      ],
    },
    {
      name: 'changeHistory',
      type: 'ui',
      admin: { components: { Field: '@/components/Changes/ChangeHistory' } },
    },
    {
      name: 'changeNumber',
      type: 'text',
      unique: true,
      admin: { position: 'sidebar', readOnly: true },
    },
    {
      name: 'requestedByName',
      label: 'Requested by',
      type: 'text',
      admin: { position: 'sidebar', readOnly: true },
    },
    {
      name: 'assigneeName',
      label: 'Assigned to',
      type: 'text',
      admin: { position: 'sidebar', readOnly: true },
    },
    { name: 'revision', type: 'number', admin: { hidden: true } },
    { name: 'requestedBy', type: 'text', admin: { hidden: true } },
    { name: 'approvedBy', type: 'text', admin: { hidden: true } },
    { name: 'approvedRevision', type: 'number', admin: { hidden: true } },
    {
      name: 'approvedAt',
      type: 'date',
      admin: { position: 'sidebar', readOnly: true, date: { pickerAppearance: 'dayAndTime' } },
    },
    { name: 'startedBy', type: 'text', admin: { hidden: true } },
    {
      name: 'startedAt',
      type: 'date',
      admin: { position: 'sidebar', readOnly: true, date: { pickerAppearance: 'dayAndTime' } },
    },
    { name: 'closedBy', type: 'text', admin: { hidden: true } },
    {
      name: 'closedAt',
      type: 'date',
      admin: { position: 'sidebar', readOnly: true, date: { pickerAppearance: 'dayAndTime' } },
    },
  ],
  indexes: [{ fields: ['site', 'status', 'plannedStart'] }],
}
