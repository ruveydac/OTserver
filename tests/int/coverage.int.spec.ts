import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

const ui = vi.hoisted(() => ({
  openModal: vi.fn(),
  setValue: vi.fn(),
}))

vi.mock('next/headers', () => ({ headers: async () => new Headers() }))

vi.mock('@payloadcms/ui', async () => {
  const { createElement } = await import('react')
  return {
    Button: ({ children, ...props }: Record<string, unknown>) => {
      delete props.buttonStyle
      return createElement('button', props, children as never)
    },
    ConfirmationModal: ({ body }: { body: unknown }) => createElement('div', null, body as never),
    CopyToClipboard: ({ defaultMessage }: { defaultMessage: string }) =>
      createElement('span', null, defaultMessage),
    DefaultListView: ({ hasCreatePermission }: { hasCreatePermission?: boolean }) =>
      createElement('div', null, 'Default list', hasCreatePermission ? ' Create site' : ''),
    Gutter: ({ children }: { children: React.ReactNode }) => createElement('div', null, children),
    Link: ({ children, href }: { children: React.ReactNode; href: string }) =>
      createElement('a', { href }, children),
    useDocumentInfo: () => ({}),
    useField: () => ({ setValue: ui.setValue, value: 'nmap' }),
    useModal: () => ({ openModal: ui.openModal }),
    useConfig: () => ({ config: { routes: { admin: '/admin', api: '/api' } } }),
  }
})

import {
  adminOnly,
  adminOrSelf,
  canAssignRoles,
  canReadInitialAdminRole,
  canCreateSite,
  canCreateSiteDocument,
  canCreateUser,
  canReadSiteDocuments,
  canReadSites,
  canWriteSiteDocuments,
  canWriteSites,
  enforceWritableParent,
  enforceWritableSite,
  filterWritableSites,
  getAuthorization,
  getSiteAndDescendantIDs,
  hideFromNonAdmins,
  relationshipID,
} from '../../src/access/authorization'
import {
  AssetFields,
  cleanCustomFieldValues,
  sanitizeCustomFieldValues,
} from '../../src/collections/AssetFields'
import {
  AssetClasses,
  assignDefaultAssetClass,
  defaultAssetClasses,
  ensureAssetClass,
  findMatchingAssetClass,
  initializeAssetClasses,
  validateAssignmentRegex,
} from '../../src/collections/AssetClasses'
import { AssetImports } from '../../src/collections/AssetImports'
import { AssetObservations } from '../../src/collections/AssetObservations'
import {
  AssetIdentifiers,
  AssetInstallations,
  NetworkEndpoints,
  ServiceBindings,
} from '../../src/collections/Identity'
import { Sites, filterSiteParents } from '../../src/collections/Sites'
import { TopologyLinks } from '../../src/collections/TopologyLinks'
import {
  UserRoles,
  ensureAdminRole,
  initializeAuthorization,
} from '../../src/collections/UserRoles'
import { Users } from '../../src/collections/Users'
import { Vulnerabilities, VulnerabilityFeeds } from '../../src/collections/Vulnerabilities'
import { WorkerHeartbeats, WorkerLeases } from '../../src/collections/WorkerState'
import { Icon, Logo } from '../../src/components/Brand'
import BeforeDashboard from '../../src/components/BeforeDashboard'
import ImportInstructions from '../../src/components/ImportInstructions'
import LogoutButton from '../../src/components/LogoutButton'
import SiteTreeView, { buildSiteTree } from '../../src/components/SiteTreeView'

class TestObjectId {
  constructor(readonly value: string) {}

  static isValid(value: string) {
    return /^[\da-f]{24}$/i.test(value)
  }
}
import { parseAssetSearch } from '../../src/search/assetLucene'
import { whereToLucene } from '../../src/search/whereToLucene'

const invoke = async (hook: unknown, args: unknown) =>
  (hook as (args: never) => unknown)(args as never)

const request = (role: Record<string, unknown> | undefined = undefined) => {
  const find = vi.fn(
    async ({
      collection,
      where,
    }: {
      collection: string
      where?: { parent?: { in?: unknown[] } }
    }) => {
      if (collection === 'user-roles') return { docs: role ? [role] : [] }
      const parents = (where?.parent?.in ?? []).map(String)
      return {
        docs: parents.includes('plant') ? [{ id: 'line' }, { id: 'plant' }] : [],
      }
    },
  )
  return {
    context: {},
    payload: { count: vi.fn(), create: vi.fn().mockResolvedValue({ id: 'admin-role' }), find },
    user: role ? { collection: 'users', id: 'user-1', role: 'role-1' } : undefined,
  }
}

describe('site authorization', () => {
  it('resolves relationships, descendants, permissions, and the request cache', async () => {
    expect(relationshipID({ id: { id: 7 } })).toBe(7)
    expect(relationshipID(null)).toBeUndefined()

    const req = request({
      permissions: [
        { access: 'read-write', site: 'plant' },
        { access: 'read', site: { id: 'archive' } },
        { access: 'read', site: null },
      ],
    })
    expect(await getSiteAndDescendantIDs(['plant'], req as never)).toEqual(['plant', 'line'])
    const authorization = await getAuthorization(req as never)
    expect(authorization).toEqual({
      canApproveChanges: false,
      canConfigureOtter: false,
      isAdmin: false,
      readableSiteIDs: ['plant', 'archive', 'line'],
      writableSiteIDs: ['plant', 'line'],
    })
    expect(await getAuthorization(req as never)).toBe(authorization)
    expect(req.payload.find).toHaveBeenCalledTimes(7)
  })

  it('handles anonymous, missing-role, and admin access', async () => {
    expect(await getAuthorization(request() as never)).toEqual({
      canApproveChanges: false,
      canConfigureOtter: false,
      isAdmin: false,
      readableSiteIDs: [],
      writableSiteIDs: [],
    })
    const missing = request()
    missing.user = { collection: 'users', id: 'user-1', role: 'missing' } as never
    expect(await getAuthorization(missing as never)).toMatchObject({ isAdmin: false })
    const keyPrincipal = request({ isAdmin: true })
    keyPrincipal.user = { collection: 'payload-mcp-api-keys', id: 'key-1', role: 'role-1' }
    expect(await getAuthorization(keyPrincipal as never)).toMatchObject({ isAdmin: false })
    expect(await adminOrSelf({ req: keyPrincipal } as never)).toBe(false)

    const admin = request({ isAdmin: true })
    expect(await adminOnly({ req: admin } as never)).toBe(true)
    expect(await adminOrSelf({ req: admin } as never)).toBe(true)
    expect(await canAssignRoles({ req: admin } as never)).toBe(true)
    expect(await canReadSites({ req: admin } as never)).toBe(true)
    expect(await canWriteSites({ req: admin } as never)).toBe(true)
    expect(await canReadSiteDocuments({ req: admin } as never)).toBe(true)
    expect(await canWriteSiteDocuments({ req: admin } as never)).toBe(true)
    expect(await filterWritableSites({ req: admin } as never)).toBe(true)
    expect(hideFromNonAdmins({ user: { role: { isAdmin: true } } })).toBe(false)
    expect(hideFromNonAdmins({ user: null })).toBe(true)
  })

  it('returns scoped filters and enforces writable sites', async () => {
    const req = request({ permissions: [{ access: 'read-write', site: 'plant' }] })
    expect(await adminOrSelf({ req } as never)).toEqual({ id: { equals: 'user-1' } })
    expect(await canReadSites({ req } as never)).toEqual({ id: { in: ['plant', 'line'] } })
    expect(await canWriteSites({ req } as never)).toEqual({ id: { in: ['plant', 'line'] } })
    expect(await canReadSiteDocuments({ req } as never)).toEqual({
      site: { in: ['plant', 'line'] },
    })
    expect(await canWriteSiteDocuments({ req } as never)).toEqual({
      site: { in: ['plant', 'line'] },
    })
    expect(await filterWritableSites({ req } as never)).toEqual({ id: { in: ['plant', 'line'] } })
    expect(await canCreateSite({ data: { parent: 'plant' }, req } as never)).toBe(true)
    expect(await canCreateSite({ data: { parent: 'other' }, req } as never)).toBe(false)
    expect(await canCreateSiteDocument({ data: { site: 'line' }, req } as never)).toBe(true)
    expect(await canCreateSiteDocument({ data: { site: 'other' }, req } as never)).toBe(false)
    expect(await canCreateSite({ req } as never)).toBe(true)
    expect(await canCreateSiteDocument({ req } as never)).toBe(true)

    await expect(invoke(enforceWritableSite, { data: { site: 'other' }, req })).rejects.toThrow(
      'write access',
    )
    await expect(invoke(enforceWritableParent, { data: { parent: 'other' }, req })).rejects.toThrow(
      'parent site',
    )
    expect(
      await invoke(enforceWritableSite, { data: {}, originalDoc: { site: 'plant' }, req }),
    ).toEqual({})
    expect(await invoke(enforceWritableParent, { data: {}, req })).toEqual({})
  })

  it('allows only the initial anonymous user creation', async () => {
    const req = request()
    req.payload.count
      .mockResolvedValueOnce({ totalDocs: 0 })
      .mockResolvedValueOnce({ totalDocs: 1 })
      .mockResolvedValueOnce({ totalDocs: 1 })
    expect(await canCreateUser({ req } as never)).toBe(true)
    expect(await canCreateUser({ req } as never)).toBe(false)
    expect(await canAssignRoles({ req } as never)).toBe(false)
    expect(await adminOrSelf({ req } as never)).toBe(false)

    const initialUserRequest = request()
    initialUserRequest.payload.count.mockResolvedValue({ totalDocs: 0 })
    expect(await canReadInitialAdminRole({ req: initialUserRequest } as never)).toEqual({
      isAdmin: { equals: true },
    })
    expect(await canAssignRoles({ req: initialUserRequest } as never)).toBe(true)
  })
})

describe('collection safety hooks', () => {
  it('filters parents and rejects hierarchy cycles and used-site deletion', async () => {
    const req = request({ permissions: [{ access: 'read-write', site: 'plant' }] })
    expect(await filterSiteParents({ id: 'plant', req } as never)).toEqual({
      and: [{ id: { not_in: ['plant', 'line'] } }, { id: { in: ['plant', 'line'] } }],
    })
    expect(await filterSiteParents({ req: request() } as never)).toBe(true)

    const cycleReq = {
      payload: { findByID: vi.fn().mockResolvedValue({ parent: 'site-1' }) },
    }
    await expect(
      invoke(Sites.hooks?.beforeChange?.[1], {
        data: { parent: 'site-2' },
        originalDoc: { id: 'site-1' },
        req: cycleReq,
      }),
    ).rejects.toThrow('own parent or descendant')
    expect(
      await invoke(Sites.hooks?.beforeChange?.[1], { data: {}, originalDoc: {}, req: cycleReq }),
    ).toEqual({})

    const pathReq = {
      payload: {
        find: vi.fn().mockResolvedValue({ docs: [{ id: 'child' }] }),
        findByID: vi.fn().mockResolvedValue({ name: 'Plant', path: 'Plant' }),
        update: vi.fn().mockResolvedValue({}),
      },
    }
    expect(
      await invoke(Sites.hooks?.beforeValidate?.[0], {
        data: { name: 'Plant' },
        req: pathReq,
      }),
    ).toMatchObject({ path: 'Plant' })
    expect(
      await invoke(Sites.hooks?.beforeValidate?.[0], {
        data: { name: 'Line 1', parent: 'plant' },
        req: pathReq,
      }),
    ).toMatchObject({ path: 'Plant / Line 1' })
    const changed = { id: 'plant', path: 'New Plant' }
    expect(
      await invoke(Sites.hooks?.afterChange?.[0], {
        doc: changed,
        operation: 'update',
        previousDoc: { path: 'Old Plant' },
        req: pathReq,
      }),
    ).toBe(changed)
    expect(pathReq.payload.update).toHaveBeenCalledWith(
      expect.objectContaining({ data: {}, id: 'child' }),
    )
    expect(
      await invoke(Sites.hooks?.afterChange?.[0], {
        doc: changed,
        operation: 'update',
        previousDoc: { path: 'New Plant' },
        req: pathReq,
      }),
    ).toBe(changed)

    const deleteReq = {
      transactionID: 'test',
      payload: {
        count: vi.fn().mockResolvedValue({ totalDocs: 0 }),
        db: {
          connection: { base: { Types: { ObjectId: TestObjectId } } },
          sessions: { test: {} },
          collections: {
            sites: {
              collection: { updateOne: vi.fn().mockResolvedValue({ matchedCount: 1 }) },
            },
          },
        },
      },
    }
    await expect(
      invoke(Sites.hooks?.beforeDelete?.[0], {
        id: '507f1f77bcf86cd799439011',
        req: deleteReq,
      }),
    ).resolves.toBeUndefined()
    deleteReq.payload.count.mockResolvedValueOnce({ totalDocs: 1 })
    await expect(
      invoke(Sites.hooks?.beforeDelete?.[0], {
        id: '507f1f77bcf86cd799439011',
        req: deleteReq,
      }),
    ).rejects.toThrow('Move or delete')
  })

  it('protects field types and sanitizes configured custom values', async () => {
    expect(cleanCustomFieldValues(undefined, [])).toEqual({})
    expect(() => cleanCustomFieldValues([], [])).toThrow('must be an object')
    expect(() =>
      cleanCustomFieldValues({ number: Number.NaN }, [{ id: 'number', type: 'number' }]),
    ).toThrow('Invalid value')
    expect(cleanCustomFieldValues({ date: '2024-02-29' }, [{ id: 'date', type: 'date' }])).toEqual({
      date: '2024-02-29',
    })
    expect(() =>
      cleanCustomFieldValues({ date: '2024-02-30' }, [{ id: 'date', type: 'date' }]),
    ).toThrow('Invalid value')
    await expect(
      invoke(AssetFields.hooks?.beforeChange?.[0], {
        data: { type: 'number' },
        originalDoc: { type: 'text' },
      }),
    ).rejects.toThrow('cannot be changed')

    const data = { customFields: { known: 'value' }, untouched: true }
    const req = {
      payload: { find: vi.fn().mockResolvedValue({ docs: [{ id: 'known', type: 'text' }] }) },
    }
    expect(await invoke(sanitizeCustomFieldValues, { data, req })).toEqual(data)
  })

  it('validates custom asset-field assignment conditions', async () => {
    const rules = AssetClasses.fields.find(
      (field) => field.type === 'array' && field.name === 'assignmentRules',
    )
    if (!rules || rules.type !== 'array') throw new Error('Expected assignment rule fields.')
    const conditions = rules.fields.find(
      (field) => field.type === 'array' && field.name === 'conditions',
    )
    if (!conditions || conditions.type !== 'array') throw new Error('Expected rule conditions.')
    const customField = conditions.fields.find(
      (field) => field.type === 'relationship' && field.name === 'customField',
    )
    if (!customField || customField.type !== 'relationship')
      throw new Error('Expected a custom asset-field relationship.')

    const visibleWhen = customField.admin?.condition
    if (typeof visibleWhen !== 'function')
      throw new Error('Expected a custom-field visibility rule.')
    expect(visibleWhen({}, { field: 'customField' } as never, {} as never)).toBe(true)
    expect(visibleWhen({}, { field: 'vendor' } as never, {} as never)).toBe(false)

    const validate = customField.validate
    if (typeof validate !== 'function') throw new Error('Expected custom-field validation.')
    const args = {
      event: 'onChange',
      relationTo: 'asset-fields',
      req: {
        payload: {
          collections: { 'asset-fields': { customIDType: 'number' } },
          db: { defaultIDType: 'number' },
        },
        t: (key: string) => key,
      },
      siblingData: { field: 'customField' },
    }
    await expect(validate(undefined, args as never)).resolves.toBe('Select a custom asset field.')
    await expect(
      validate(undefined, { ...args, siblingData: { field: 'vendor' } } as never),
    ).resolves.toBe(true)
    await expect(validate(123 as never, args as never)).resolves.toBe(true)
    await expect(validate('invalid' as never, args as never)).resolves.toContain(
      'invalid relationships',
    )
  })

  it('protects the Admin role and assigns the first user', async () => {
    const protect = UserRoles.hooks?.beforeChange?.[0]
    expect(await invoke(protect, { context: {}, data: { name: 'Editor' } })).toEqual({
      isAdmin: false,
      name: 'Editor',
    })
    expect(
      await invoke(protect, { context: {}, data: {}, originalDoc: { isAdmin: true } }),
    ).toEqual({
      isAdmin: true,
      name: 'Admin',
      permissions: [],
    })
    expect(
      await invoke(protect, { context: { ensureAdminRole: true }, data: { name: 'Editor' } }),
    ).toEqual({ isAdmin: true, name: 'Admin', permissions: [] })

    const payload = {
      create: vi.fn().mockResolvedValue({ id: 'admin-role' }),
      find: vi
        .fn()
        .mockResolvedValueOnce({ docs: [] })
        .mockResolvedValue({
          docs: [{ id: 'admin-role', isAdmin: true, name: 'Admin', permissions: [] }],
        }),
      update: vi.fn(),
    }
    expect(await ensureAdminRole(payload as never)).toEqual({ id: 'admin-role' })
    await initializeAuthorization(payload as never)
    expect(payload.create).toHaveBeenCalledTimes(1)
    expect(payload.update).not.toHaveBeenCalled()

    const userReq = {
      payload: {
        count: vi.fn(() => {
          throw new Error('count must not run in the first-user transaction')
        }),
        create: vi.fn(),
        find: vi.fn(async ({ collection }: { collection: string }) =>
          collection === 'users'
            ? { docs: [] }
            : { docs: [{ id: 'admin-role', isAdmin: true, name: 'Admin', permissions: [] }] },
        ),
      },
    }
    expect(
      await invoke(Users.hooks?.beforeValidate?.[0], {
        data: { email: 'first@example.test' },
        operation: 'create',
        req: userReq,
      }),
    ).toMatchObject({ role: 'admin-role' })
    expect(userReq.payload.count).not.toHaveBeenCalled()
    expect(userReq.payload.find).toHaveBeenCalledWith(
      expect.objectContaining({ collection: 'users', pagination: false }),
    )
    const roleField = Users.fields.find(
      (field) => field.type === 'relationship' && field.name === 'role',
    ) as {
      defaultValue: (args: { req: unknown }) => unknown
    }
    expect(await roleField.defaultValue({ req: userReq })).toBe('admin-role')
    expect(
      await invoke(Users.hooks?.beforeValidate?.[0], {
        data: {},
        operation: 'update',
        req: userReq,
      }),
    ).toEqual({})

    const repairedRole = {
      id: 'admin-role',
      isAdmin: false,
      name: 'Administrator',
      permissions: [],
    }
    const repairPayload = {
      find: vi.fn().mockResolvedValue({ docs: [repairedRole] }),
      update: vi.fn().mockResolvedValue({ ...repairedRole, isAdmin: true, name: 'Admin' }),
    }
    await ensureAdminRole(repairPayload as never)
    expect(repairPayload.update).toHaveBeenCalled()

    const deleteRole = UserRoles.hooks?.beforeDelete?.[0]
    const roleReq = {
      transactionID: 'test',
      payload: {
        count: vi.fn().mockResolvedValue({ totalDocs: 1 }),
        findByID: vi.fn().mockResolvedValue({ isAdmin: true }),
        db: {
          connection: { base: { Types: { ObjectId: TestObjectId } } },
          sessions: { test: {} },
          collections: {
            'user-roles': {
              collection: { updateOne: vi.fn().mockResolvedValue({ matchedCount: 1 }) },
            },
          },
        },
      },
    }
    await expect(invoke(deleteRole, { id: 'admin-role', req: roleReq })).rejects.toThrow(
      'Admin role cannot be deleted',
    )
    roleReq.payload.findByID.mockResolvedValue({ isAdmin: false })
    await expect(
      invoke(deleteRole, { id: '507f1f77bcf86cd799439011', req: roleReq }),
    ).rejects.toThrow('Assign affected users')
    roleReq.payload.count.mockResolvedValue({ totalDocs: 0 })
    await expect(
      invoke(deleteRole, { id: '507f1f77bcf86cd799439011', req: roleReq }),
    ).resolves.toBeUndefined()
    // The reference lock fails closed: no session, an unknown ID, or a role that vanished.
    const updateOne = roleReq.payload.db.collections['user-roles'].collection.updateOne
    updateOne.mockResolvedValue({ matchedCount: 0 })
    await expect(
      invoke(deleteRole, { id: '507f1f77bcf86cd799439011', req: roleReq }),
    ).rejects.toThrow('Select an existing role.')
    await expect(invoke(deleteRole, { id: 'not-a-role-id', req: roleReq })).rejects.toThrow(
      'Select an existing role.',
    )
    await expect(
      invoke(deleteRole, {
        id: '507f1f77bcf86cd799439011',
        req: { ...roleReq, transactionID: 'missing-session' },
      }),
    ).rejects.toThrow('database transaction')
  })

  it('seeds asset-class rules without migrating legacy asset fields at startup', async () => {
    const updates: unknown[] = []
    const payload = {
      count: vi.fn().mockResolvedValue({ totalDocs: 1 }),
      find: vi
        .fn()
        .mockImplementation(async ({ where }: { where?: { legacyKey?: { equals?: string } } }) => {
          return where?.legacyKey?.equals === 'plc'
            ? {
                docs: [
                  {
                    assignmentRules: [
                      { conditions: [{ field: 'vendor', regex: 'already current' }] },
                      { manufacturerRegex: 'partial legacy' },
                      { enabled: false, manufacturerRegex: 'kept', modelRegex: 'kept' },
                    ],
                    id: 'class-plc',
                    ruleSeedVersion: 0,
                  },
                ],
              }
            : { docs: [] }
        }),
      update: vi.fn().mockImplementation(async (value: unknown) => {
        updates.push(value)
        return value
      }),
    }

    await initializeAssetClasses(payload as never)
    expect(updates).toHaveLength(1)
    expect(updates).toContainEqual(
      expect.objectContaining({
        data: expect.objectContaining({
          assignmentRules: [
            { conditions: [{ field: 'vendor', regex: 'already current' }] },
            { manufacturerRegex: 'partial legacy' },
            {
              enabled: false,
              conditions: [
                { field: 'vendor', regex: 'kept' },
                { field: 'model', regex: 'kept' },
              ],
            },
          ],
        }),
        id: 'class-plc',
      }),
    )

    const emptyRules = {
      count: vi.fn().mockResolvedValue({ totalDocs: 1 }),
      find: vi
        .fn()
        .mockImplementation(async ({ where }: { where?: { legacyKey?: { equals?: string } } }) =>
          where?.legacyKey?.equals === 'plc'
            ? { docs: [{ assignmentRules: [], id: 'class-plc', ruleSeedVersion: 0 }] }
            : { docs: [] },
        ),
      update: vi.fn().mockResolvedValue({}),
    }
    await initializeAssetClasses(emptyRules as never)
    expect(emptyRules.update).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({
          assignmentRules: expect.arrayContaining([
            expect.objectContaining({
              conditions: expect.arrayContaining([expect.objectContaining({ field: 'vendor' })]),
            }),
          ]),
        }),
        id: 'class-plc',
      }),
    )
  })

  it('validates assignment rules and falls back to the Other class', async () => {
    expect(validateAssignmentRegex('')).toBe('Enter a regular expression.')
    expect(validateAssignmentRegex(undefined)).toBe('Enter a regular expression.')
    expect(validateAssignmentRegex('(model)\\1')).toBe(
      'Backreferences are not supported in assignment rules.',
    )

    const ruleless = { find: vi.fn().mockResolvedValue({ docs: [{ id: 'class-1', name: 'PLC' }] }) }
    expect(
      await findMatchingAssetClass(ruleless as never, { vendor: 'Siemens', model: 'S7-1500' }),
    ).toBeUndefined()

    const arrayClass = {
      assignmentRules: [{ conditions: [{ field: 'vendor', regex: '^Acme$' }] }],
      id: 'class-array',
    }
    const arrayPayload = {
      find: vi.fn(({ collection }: { collection: string }) =>
        Promise.resolve({ docs: collection === 'asset-fields' ? [] : [arrayClass] }),
      ),
    }
    await expect(
      findMatchingAssetClass(arrayPayload as never, { vendor: ['Acme', 42, null] }),
    ).resolves.toBe(arrayClass)

    const invalidClass = {
      assignmentRules: [
        {
          conditions: [
            { customField: 'missing-field', field: 'customField', regex: '.*' },
            { field: '', regex: '.*' },
          ],
        },
      ],
      id: 'class-invalid',
    }
    const invalidPayload = {
      find: vi.fn(({ collection }: { collection: string }) =>
        Promise.resolve({ docs: collection === 'asset-fields' ? [] : [invalidClass] }),
      ),
    }
    await expect(
      findMatchingAssetClass(invalidPayload as never, { customFields: {}, vendor: 'Acme' }),
    ).resolves.toBeUndefined()

    const created: unknown[] = []
    const empty = {
      create: vi.fn(async (value: unknown) => {
        created.push(value)
        return { id: 'class-other' }
      }),
      find: vi.fn().mockResolvedValue({ docs: [] }),
    }
    expect(await ensureAssetClass(empty as never, 'not-a-class-key')).toEqual({ id: 'class-other' })
    expect(created[0]).toMatchObject({
      data: { assignmentPriority: 100, legacyKey: 'other', name: 'Other' },
    })

    const seeded: unknown[] = []
    const fresh = {
      count: vi.fn().mockResolvedValue({ totalDocs: 0 }),
      create: vi.fn(async (value: unknown) => {
        seeded.push(value)
        return { id: 'class-new' }
      }),
      find: vi.fn().mockResolvedValue({ docs: [] }),
      update: vi.fn(async (value: unknown) => value),
    }
    await initializeAssetClasses(fresh as never)
    expect(seeded.length).toBe(defaultAssetClasses.length)
  })

  it('assigns asset classes from rules, provenance, and legacy types', async () => {
    const classReq = (docs: unknown[]) => ({
      context: {},
      payload: {
        create: vi.fn().mockResolvedValue({ id: 'class-other' }),
        find: vi.fn().mockResolvedValue({ docs }),
      },
    })
    const matching = [
      {
        assignmentRules: [{ manufacturerRegex: 'Siemens', modelRegex: 'S7-1500' }],
        id: 'class-plc',
        name: 'PLC',
      },
    ]

    const matchedReq = classReq(matching)
    expect(
      await invoke(assignDefaultAssetClass, {
        context: {},
        data: { model: 'S7-1500', vendor: 'Siemens' },
        originalDoc: { fieldProvenance: { vendor: { quality: 'low', source: 'otserver-otter' } } },
        req: matchedReq,
      }),
    ).toEqual({
      assetClass: 'class-plc',
      fieldProvenance: {
        assetClass: { quality: 'medium', source: 'asset-class-rule' },
        vendor: { quality: 'low', source: 'otserver-otter' },
      },
      model: 'S7-1500',
      vendor: 'Siemens',
    })
    expect(matchedReq.context).toMatchObject({ assetClassRuleAssignment: true })

    expect(
      await invoke(assignDefaultAssetClass, {
        context: {},
        data: {},
        originalDoc: {
          assetClass: 'class-1',
          fieldProvenance: { assetClass: { quality: 'medium', source: 'asset-class-rule' } },
          model: 'Unmatched',
          vendor: 'Unmatched',
        },
        req: classReq(matching),
      }),
    ).toMatchObject({ fieldProvenance: { assetClass: { quality: 'low', source: 'default' } } })

    for (const fieldProvenance of ['junk', []]) {
      expect(
        await invoke(assignDefaultAssetClass, {
          context: {},
          data: {},
          originalDoc: { assetClass: 'class-1', fieldProvenance },
          req: classReq([]),
        }),
      ).toEqual({})
    }

    const legacyReq = classReq([])
    expect(
      await invoke(assignDefaultAssetClass, {
        context: {},
        data: { assetType: 'plc' },
        req: legacyReq,
      }),
    ).toMatchObject({ assetClass: 'class-other', assetType: null })
    expect(legacyReq.payload.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ legacyKey: 'plc', name: 'PLC' }),
      }),
    )

    const emptyReq = classReq([])
    expect(await invoke(assignDefaultAssetClass, { context: {}, req: emptyReq })).toMatchObject({
      assetClass: 'class-other',
      fieldProvenance: { assetClass: { quality: 'low', source: 'default' } },
    })
    expect(emptyReq.context).toMatchObject({ assetClassDefaultAssignment: true })
  })

  it('imports defensively and records failures on the import document', async () => {
    const hook = AssetImports.hooks?.afterChange?.[0]
    const scan = {
      devices: [
        {
          interfaces: [],
          macAddress: 'AA:BB:CC:DD:EE:01',
          macAddresses: ['AA:BB:CC:DD:EE:01'],
          ipAddresses: [],
          observations: [
            {
              fields: { name: 'PLC 1' },
              observedAt: '2026-09-01T08:00:00.000Z',
              raw: {},
              source: 's7',
              warnings: [],
            },
          ],
          ports: [],
        },
      ],
      format: 'otserver-scan',
      links: [
        {
          local: { macAddress: '00:11:22:33:44:55' },
          observedAt: '2026-09-01T08:00:00.000Z',
          remote: { macAddress: '66:77:88:99:AA:BB' },
          raw: {},
          source: 'lldp',
        },
      ],
      scan: {
        id: '0c66dd2d-b5f2-462a-86ae-d43ef798ccdb',
        startedAt: '2026-09-01T08:00:00Z',
        finishedAt: '2026-09-01T08:01:00Z',
        targets: ['192.0.2.0/24'],
        interface: { id: 'test', name: 'Test adapter' },
      },
      scanner: { name: 'OTserver Otter', version: '0.4.0' },
      schemaVersion: 2,
      unresolved: [
        {
          fields: {},
          observedAt: '2026-09-01T08:00:00.000Z',
          raw: {},
          source: 'arp',
          warnings: [],
        },
      ],
      warnings: ['interface down'],
      errors: [],
    }
    const file = { data: Buffer.from(JSON.stringify(scan)) }
    const importReq = (payload: Record<string, unknown>) => ({ context: {}, file, payload })

    const updates: unknown[] = []
    const payload = {
      logger: { error: vi.fn() },
      update: vi.fn(async (value: unknown) => {
        updates.push(value)
        return value
      }),
    }

    const failed = await invoke(hook, {
      context: {},
      doc: {
        customFieldOverrides: [],
        id: 'import-1',
        site: 'site-1',
        source: 'otserver-otter',
        sourceVersion: '',
      },
      req: importReq(payload),
    })
    expect(failed).toMatchObject({ data: { status: 'failed', createdAssets: 0, updatedAssets: 0 } })
    expect((failed as { data: { error: string } }).data.error).toContain('replica-set')

    expect(
      await invoke(hook, {
        context: {},
        doc: { id: 'import-2', site: null, source: 'otserver-otter' },
        req: importReq(payload),
      }),
    ).toMatchObject({
      data: { error: 'Select a site before importing assets.', status: 'failed' },
    })

    expect(
      await invoke(hook, {
        context: {},
        doc: { id: 'import-3', site: 'site-1', source: 'otserver-otter' },
        req: {
          context: {},
          file: {
            data: {
              toString: () => {
                throw 'not an error object'
              },
            },
          },
          payload,
        },
      }),
    ).toMatchObject({ data: { error: 'Import failed.', status: 'failed' } })

    expect(updates.map((update) => (update as { id: string }).id)).toEqual([
      'import-1',
      'import-2',
      'import-3',
    ])
  })

  it('keeps internal evidence collections immutable', async () => {
    for (const collection of [AssetObservations, TopologyLinks]) {
      expect(await invoke(collection.access?.create, {})).toBe(false)
      expect(await invoke(collection.access?.delete, {})).toBe(false)
      expect(await invoke(collection.access?.update, {})).toBe(false)
    }
    expect(
      Users.access?.admin?.({ req: { user: { collection: 'users', id: '1' } } } as never),
    ).toBe(true)
  })

  it('keeps identity bindings historical and prevents conflicting accepted keys', async () => {
    const endpointRequest: {
      context: Record<string, unknown>
      payload: {
        find: ReturnType<typeof vi.fn>
        findByID: ReturnType<typeof vi.fn>
        update: ReturnType<typeof vi.fn>
      }
    } = {
      context: {},
      payload: { find: vi.fn(), findByID: vi.fn(), update: vi.fn() },
    }
    const endpointHook = NetworkEndpoints.hooks?.beforeChange?.[2]
    expect(
      await invoke(endpointHook, {
        data: {
          asset: 'asset-1',
          macAddress: 'AA:BB:CC:DD:EE:01',
          site: 'site-1',
        },
        originalDoc: { id: 'endpoint-1' },
        req: endpointRequest,
      }),
    ).toMatchObject({ bindingKey: expect.any(String) })
    await expect(
      invoke(endpointHook, {
        data: {},
        originalDoc: { endedAt: '2026-01-01T00:00:00.000Z', id: 'endpoint-1' },
        req: endpointRequest,
      }),
    ).rejects.toThrow('Historical endpoints')
    await expect(
      invoke(endpointHook, {
        data: { endedAt: '2026-01-02T00:00:00.000Z' },
        originalDoc: { id: 'endpoint-1' },
        req: endpointRequest,
      }),
    ).rejects.toThrow('Close endpoints')
    await expect(
      invoke(endpointHook, {
        data: { asset: 'asset-1', site: 'site-1' },
        originalDoc: { id: 'endpoint-1' },
        req: endpointRequest,
      }),
    ).rejects.toThrow('interface identifier')

    endpointRequest.context.identityAction = true
    expect(
      await invoke(endpointHook, {
        data: { endedAt: '2026-01-02T00:00:00.000Z', interfaceKey: 'ifIndex:1' },
        originalDoc: { id: 'endpoint-1' },
        req: endpointRequest,
      }),
    ).toMatchObject({ bindingKey: expect.any(String) })

    const serviceHook = ServiceBindings.hooks?.beforeChange?.[3]
    await expect(
      invoke(serviceHook, {
        data: { endpoint: 'endpoint-1', port: 1.5 },
        originalDoc: {},
        req: { context: {} },
      }),
    ).rejects.toThrow('integers')
    expect(
      await invoke(serviceHook, {
        data: {
          address: '192.0.2.1',
          endpoint: 'endpoint-1',
          port: 102,
          protocol: 's7',
          transport: 'tcp',
        },
        originalDoc: {},
        req: { context: {} },
      }),
    ).toMatchObject({ bindingKey: expect.any(String) })

    const identifierRequest = {
      context: {},
      payload: {
        find: vi.fn().mockResolvedValue({ docs: [] }),
        findByID: vi.fn().mockResolvedValue({ id: 'asset-1', identityRevision: 2 }),
        update: vi.fn(),
      },
    }
    const identifierHook = AssetIdentifiers.hooks?.beforeChange?.[2]
    const identifier = await invoke(identifierHook, {
      data: {
        asset: 'asset-1',
        authority: 'cip',
        manufacturer: '1',
        scope: 'cpu',
        serial: '000000AB',
        site: 'site-1',
        state: 'accepted',
      },
      req: identifierRequest,
    })
    expect(identifier).toMatchObject({ key: expect.any(String), serial: '000000AB' })
    identifierRequest.payload.find.mockResolvedValue({ docs: [{ id: 'other-key' }] })
    await expect(
      invoke(identifierHook, {
        data: {
          asset: 'asset-1',
          authority: 'cip',
          manufacturer: '1',
          scope: 'cpu',
          serial: '000000AC',
          site: 'site-1',
          state: 'accepted',
        },
        req: identifierRequest,
      }),
    ).rejects.toThrow('Conflicting accepted hardware serials')
  })

  it('computes installation identity fields for unknown slots and removals', async () => {
    const hook = AssetInstallations.hooks?.beforeChange?.[3]
    const req = {
      payload: {
        findByID: vi.fn().mockResolvedValue({ uuid: '6ba7b810-9dad-11d1-80b4-00c04fd430c8' }),
      },
    }
    expect(
      await invoke(hook, {
        data: { module: 'module-1', parent: 'parent-1' },
        req,
      }),
    ).toMatchObject({ activeModule: 'module-1', activeSlot: 'unknown:module-1', slotUUID: null })
    expect(
      await invoke(hook, {
        data: { module: 'module-1', parent: 'parent-1', slotPath: '0/1' },
        req,
      }),
    ).toMatchObject({ activeModule: 'module-1', slotUUID: expect.any(String) })
    expect(
      await invoke(hook, {
        data: { module: 'module-1', parent: 'parent-1', removedAt: '2026-01-02T00:00:00.000Z' },
        originalDoc: { id: 'installation-1' },
        req,
      }),
    ).toMatchObject({
      activeModule: 'removed:installation-1',
      activeSlot: 'removed:installation-1',
    })
  })

  it('keeps vulnerability and worker state collections read-only and admin-scoped', async () => {
    for (const collection of [
      Vulnerabilities,
      VulnerabilityFeeds,
      WorkerLeases,
      WorkerHeartbeats,
    ]) {
      expect(await invoke(collection.access?.create, {})).toBe(false)
      expect(await invoke(collection.access?.update, {})).toBe(false)
      expect(await invoke(collection.access?.delete, {})).toBe(false)
    }
    expect(await invoke(Vulnerabilities.access?.read, { req: { user: undefined } })).toBe(false)
    expect(await invoke(Vulnerabilities.access?.read, { req: { user: { id: 'user-1' } } })).toBe(
      true,
    )
    expect(await invoke(VulnerabilityFeeds.access?.read, { req: request({ isAdmin: true }) })).toBe(
      true,
    )
    expect(await invoke(VulnerabilityFeeds.access?.read, { req: request() })).toBe(false)
    expect(
      await invoke(VulnerabilityFeeds.admin?.hidden, { user: { role: { isAdmin: true } } }),
    ).toBe(false)
    expect(
      await invoke(VulnerabilityFeeds.admin?.hidden, { user: { role: { isAdmin: false } } }),
    ).toBe(true)
  })
})

describe('admin presentation', () => {
  it('renders dashboard metrics, actions, and recent assets', async () => {
    const payload = {
      config: { routes: { admin: '/admin' } },
      auth: vi.fn().mockResolvedValue({ user: null }),
      count: vi
        .fn()
        .mockResolvedValueOnce({ totalDocs: 4 })
        .mockResolvedValueOnce({ totalDocs: 2 })
        .mockResolvedValueOnce({ totalDocs: 1 })
        .mockResolvedValueOnce({ totalDocs: 3 }),
      find: vi.fn().mockResolvedValue({
        docs: [
          {
            id: 'asset-1',
            ipAddress: '192.0.2.1',
            name: 'PLC',
            site: { id: 'site-1', name: 'Plant' },
            status: 'online',
            updatedAt: '2026-08-10',
          },
        ],
      }),
    }
    const view = await BeforeDashboard({
      payload: payload as never,
      permissions: {
        collections: {
          assets: { create: true },
          'asset-imports': { create: true },
          sites: { read: true },
          'otter-scanners': { read: true },
        },
      } as never,
    })
    const html = renderToStaticMarkup(view)
    expect(html).toContain('Total assets</span><strong>4')
    expect(html).toContain('Manage sites')
    expect(html).toContain('Manage Otter scanners')
    expect(html).toContain('PLC')
    expect(html).toContain('Plant')
  })

  it('renders empty dashboard and only the site hierarchy without create permission', async () => {
    const payload = {
      auth: vi.fn().mockResolvedValue({ user: null }),
      config: { routes: { admin: '/admin' } },
      count: vi.fn().mockResolvedValue({ totalDocs: 0 }),
      find: vi.fn().mockResolvedValue({ docs: [] }),
    }
    expect(renderToStaticMarkup(await BeforeDashboard({ payload: payload as never }))).toContain(
      'No assets yet',
    )
    const html = renderToStaticMarkup(
      await SiteTreeView({
        enableRowSelections: false,
        hasCreatePermission: false,
        newDocumentURL: '/admin/collections/sites/create',
        payload,
      } as never),
    )
    expect(html).toContain('No sites yet')
    expect(html).not.toContain('Default list')
    expect(html).not.toContain('Create site')
  })

  it('renders a site hierarchy and the small admin components', async () => {
    const sites = [
      {
        id: 'child',
        name: 'Line 2',
        parent: 'root',
        type: { id: 'line', name: 'Production line' },
        updatedAt: '2026-08-10',
      },
      {
        id: 'root',
        name: 'Plant',
        parent: null,
        type: { id: 'plant', name: 'Site / plant', blockImports: true },
        updatedAt: '2026-08-10',
      },
      {
        id: 'orphan',
        name: 'Remote',
        parent: 'missing',
        type: 'site-type',
        updatedAt: '2026-08-10',
      },
    ]
    expect(buildSiteTree(sites as never).map(({ path }) => path)).toEqual([
      'Plant',
      'Plant / Line 2',
      'Remote',
    ])
    const view = await SiteTreeView({
      enableRowSelections: true,
      hasCreatePermission: true,
      newDocumentURL: '/admin/collections/sites/create',
      payload: {
        auth: vi.fn().mockResolvedValue({ user: null }),
        config: { routes: { admin: '/admin' } },
        find: vi.fn().mockResolvedValue({ docs: sites }),
      },
    } as never)
    const html = renderToStaticMarkup(view)
    expect(html).toContain('Create site')
    expect(html).toContain('/admin/collections/sites/create')
    expect(html).not.toContain('Default list')
    expect(html).toContain('Plant / Line 2')
    expect(html).toContain('View assets')
    expect(html).toContain('Purdue overview')
    expect(html).toContain('Production line')
    expect(html).toContain('Imports blocked')
    expect(html).toContain('/collections/sites/child')
    expect(html).toContain('where%5Bsite%5D%5Bequals%5D=child')
    expect(html).toContain('where%5Bsite%5D%5Bequals%5D=root')
    expect(renderToStaticMarkup(createElement(Icon))).toContain('OTserver')
    expect(renderToStaticMarkup(createElement(Logo))).toContain('otserver.org')
    expect(renderToStaticMarkup(createElement(LogoutButton))).toContain('Log out')
  })

  it('renders every import source and its selected state', () => {
    const html = renderToStaticMarkup(createElement(ImportInstructions))
    expect(html).toContain('Selected')
    expect(html).toContain('OTserver Otter')
    expect(html).toContain('Copy command')
  })
})

describe('search edge cases', () => {
  it('serializes every graphical operator', () => {
    expect(whereToLucene()).toBe('')
    expect(whereToLucene({ and: [{}, { status: { equals: 'online' } }] })).toBe('status:"online"')
    expect(whereToLucene({ status: { in: ['online', 'offline'] } })).toBe(
      '(status:"online" OR status:"offline")',
    )
    expect(whereToLucene({ status: { not_in: ['offline'] } })).toBe('status:-"offline"')
    expect(whereToLucene({ protocols: { all: [{ value: 's7' }, { value: 'snmp' }] } })).toBe(
      '(protocols:"s7" AND protocols:"snmp")',
    )
    expect(whereToLucene({ osAccuracy: { greater_than: 1, less_than: 10 } })).toBe(
      '(osAccuracy:{1 TO *} AND osAccuracy:{* TO 10})',
    )
    expect(whereToLucene({ updatedAt: { less_than_equal: '2026-08-10' } })).toBe(
      String.raw`updatedAt:[* TO 2026\-08\-10]`,
    )
    expect(whereToLucene({ name: { not_like: 'PLC 1' } })).toBe('name:-*PLC\\ 1*')
    expect(whereToLucene({ ignored: [] } as never)).toBe('')
  })

  it('rejects unsafe or invalid Lucene features', () => {
    expect(parseAssetSearch('')).toEqual({})
    expect(parseAssetSearch('*')).toEqual({})
    expect(() => parseAssetSearch('x'.repeat(501))).toThrow('longer than 500')
    expect(() => parseAssetSearch('name:/PLC.*/')).toThrow('regular expressions')
    expect(() => parseAssetSearch('name:PLC~')).toThrow('fuzzy search')
    expect(() => parseAssetSearch('name:[A TO Z]')).toThrow('ranges are not supported')
    expect(() => parseAssetSearch('osAccuracy:[one TO 10]')).toThrow('valid number')
    expect(() => parseAssetSearch('lastSeen:[not-a-date TO *]')).toThrow('valid date')
  })
})
