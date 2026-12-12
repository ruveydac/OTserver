import type { CollectionBeforeValidateHook, CollectionConfig, PayloadRequest } from 'payload'

import {
  adminOnly,
  adminOrSelf,
  canAssignRoles,
  canCreateUser,
  hideFromNonAdmins,
} from '../../access/authorization'
import { ensureAdminRole, enforceUserRoleReference } from '../UserRoles'
import { otterMachineStrategy } from '../../otter/security'

const hasUsers = async (req: PayloadRequest) =>
  (
    await req.payload.find({
      collection: 'users',
      depth: 0,
      limit: 1,
      overrideAccess: true,
      pagination: false,
      req,
    })
  ).docs.length > 0

const assignFirstUserToAdmin: CollectionBeforeValidateHook = async ({ data, operation, req }) => {
  if (operation !== 'create' || data?.role) return data

  if (await hasUsers(req)) return data

  const adminRole = await ensureAdminRole(req.payload, req)
  return { ...data, role: adminRole.id }
}

const firstUserAdminRoleDefault = async ({ req }: { req: PayloadRequest }) => {
  if (req.user) return undefined

  if (await hasUsers(req)) return undefined

  return (await ensureAdminRole(req.payload, req)).id
}

export const Users: CollectionConfig = {
  slug: 'users',
  labels: { singular: 'User', plural: 'Users' },
  access: {
    admin: ({ req }) => req.user?.collection === 'users',
    create: canCreateUser,
    delete: adminOnly,
    read: adminOrSelf,
    update: adminOrSelf,
  },
  admin: {
    defaultColumns: ['name', 'email', 'role'],
    group: 'Access control',
    hidden: hideFromNonAdmins,
    useAsTitle: 'name',
  },
  auth: { strategies: [otterMachineStrategy], useAPIKey: true },
  fields: [
    {
      name: 'name',
      type: 'text',
    },
    {
      name: 'role',
      type: 'relationship',
      access: {
        create: canAssignRoles,
        read: canAssignRoles,
        update: canAssignRoles,
      },
      defaultValue: firstUserAdminRoleDefault as never,
      relationTo: 'user-roles',
      required: true,
    },
    {
      name: 'enableAPIKey',
      type: 'checkbox',
      admin: { hidden: true },
    },
    {
      name: 'apiKey',
      type: 'text',
      admin: { hidden: true },
    },
    {
      name: 'hasAPIKey',
      type: 'checkbox',
      admin: { hidden: true },
    },
  ],
  hooks: {
    beforeValidate: [assignFirstUserToAdmin],
    beforeChange: [enforceUserRoleReference],
  },
}
