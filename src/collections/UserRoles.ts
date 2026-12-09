import {
  APIError,
  type CollectionBeforeChangeHook,
  type CollectionBeforeDeleteHook,
  type CollectionConfig,
  type Payload,
  type PayloadRequest,
} from 'payload'

import {
  adminOnly,
  canReadInitialAdminRole,
  hideFromNonAdmins,
  relationshipID,
} from '../access/authorization'
import { mongoSession } from '../integrations/payload/mongo'

const ADMIN_ROLE_NAME = 'Admin'

const lockUserRole = async (id: number | string, req: PayloadRequest) => {
  const session = await mongoSession(req)
  if (!session) throw new APIError('Role changes require a database transaction.', 503)
  const ObjectId = req.payload.db.connection.base.Types.ObjectId
  if (!ObjectId.isValid(String(id))) throw new APIError('Select an existing role.', 400)
  // Serialize new assignments with deletion; the collection mutation supplies the audit.
  const result = await req.payload.db.collections['user-roles'].collection.updateOne(
    { _id: new ObjectId(String(id)) },
    { $inc: { referenceRevision: 1 } },
    { session },
  )
  if (!result.matchedCount) throw new APIError('Select an existing role.', 400)
}

export const enforceUserRoleReference: CollectionBeforeChangeHook = async ({
  data,
  originalDoc,
  req,
}) => {
  const id = relationshipID(data.role)
  if (!id || String(id) === String(relationshipID(originalDoc?.role))) return data
  await lockUserRole(id, req)
  return data
}

const protectAdminRole: CollectionBeforeChangeHook = ({ context, data, originalDoc }) => {
  if (context.ensureAdminRole || originalDoc?.isAdmin) {
    return { ...data, isAdmin: true, name: ADMIN_ROLE_NAME, permissions: [] }
  }
  return { ...data, isAdmin: false }
}

const preventDeletingAdminOrUsedRole: CollectionBeforeDeleteHook = async ({ id, req }) => {
  const role = await req.payload.findByID({
    collection: 'user-roles',
    depth: 0,
    id,
    overrideAccess: true,
    req,
  })
  if (role.isAdmin) throw new APIError('The Admin role cannot be deleted.', 400)
  await lockUserRole(id, req)

  const users = await req.payload.count({
    collection: 'users',
    overrideAccess: true,
    req,
    where: { role: { equals: id } },
  })
  if (users.totalDocs) throw new APIError('Assign affected users to another role first.', 400)
}

export const ensureAdminRole = async (payload: Payload, req?: PayloadRequest) => {
  const existing = await payload.find({
    collection: 'user-roles',
    depth: 0,
    limit: 1,
    overrideAccess: true,
    // This can be the first migration transaction command; do not race a pagination count.
    pagination: false,
    req,
    where: {
      or: [{ isAdmin: { equals: true } }, { name: { equals: ADMIN_ROLE_NAME } }],
    },
  })
  const role = existing.docs[0]
  if (!role) {
    return payload.create({
      collection: 'user-roles',
      context: { ensureAdminRole: true },
      data: { isAdmin: true, name: ADMIN_ROLE_NAME, permissions: [] },
      overrideAccess: true,
      req,
    })
  }
  if (role.isAdmin && role.name === ADMIN_ROLE_NAME && !role.permissions?.length) return role

  return payload.update({
    collection: 'user-roles',
    context: { ensureAdminRole: true },
    data: { isAdmin: true, name: ADMIN_ROLE_NAME, permissions: [] },
    id: role.id,
    overrideAccess: true,
    req,
  })
}

export const initializeAuthorization = async (payload: Payload) => {
  await ensureAdminRole(payload)
}

export const UserRoles: CollectionConfig = {
  slug: 'user-roles',
  labels: { singular: 'User role', plural: 'User roles' },
  access: {
    create: adminOnly,
    delete: adminOnly,
    read: canReadInitialAdminRole,
    update: adminOnly,
  },
  admin: {
    defaultColumns: ['name', 'isAdmin', 'updatedAt'],
    description: 'Assign read or write access to a site and every site underneath it.',
    group: 'Access control',
    hidden: hideFromNonAdmins,
    useAsTitle: 'name',
  },
  defaultSort: 'name',
  fields: [
    {
      name: 'name',
      type: 'text',
      required: true,
      unique: true,
    },
    {
      name: 'isAdmin',
      type: 'checkbox',
      admin: {
        description: 'The permanent Admin role has unrestricted access.',
        position: 'sidebar',
        readOnly: true,
      },
      defaultValue: false,
      label: 'Administrator',
    },
    {
      name: 'otterConfig',
      type: 'checkbox',
      admin: {
        condition: (data) => !data.isAdmin,
        description: 'Manage Otter scanners, configuration, and schedules within permitted sites.',
      },
      defaultValue: false,
      label: 'Otter configuration access',
    },
    {
      name: 'approveChanges',
      type: 'checkbox',
      defaultValue: false,
      label: 'Approve changes',
      admin: {
        condition: (data) => !data.isAdmin,
        description: 'Approve production changes at sites where this role has write access.',
      },
    },
    {
      name: 'permissions',
      type: 'array',
      admin: {
        condition: (data) => !data.isAdmin,
        description: 'Each permission applies to the selected site and all descendants.',
      },
      fields: [
        {
          name: 'site',
          type: 'relationship',
          relationTo: 'sites',
          required: true,
        },
        {
          name: 'access',
          type: 'select',
          defaultValue: 'read',
          options: [
            { label: 'Read only', value: 'read' },
            { label: 'Read / write', value: 'read-write' },
          ],
          required: true,
        },
      ],
      labels: { plural: 'Site permissions', singular: 'Site permission' },
    },
    {
      name: 'referenceRevision',
      type: 'number',
      defaultValue: 0,
      admin: { hidden: true },
      access: { create: () => false, read: () => false, update: () => false },
    },
  ],
  hooks: {
    beforeChange: [protectAdminRole],
    beforeDelete: [preventDeletingAdminOrUsedRole],
  },
}
