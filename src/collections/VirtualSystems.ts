import type { CollectionConfig, NumberFieldSingleValidation, SelectField } from 'payload'
import { number as validateNumber } from 'payload/shared'
import {
  canCreateSiteDocument,
  canReadSiteDocuments,
  canWriteSiteDocuments,
  enforceWritableSite,
  filterWritableSites,
} from '../access/authorization'
import { normalizeMAC, validateIPAddress, validateMACAddress } from '../domain/network'
import { Assets } from './Assets'
import { inventoryFields } from './inventoryFields'
import { sanitizeCustomFieldValues } from './AssetFields'
import { saveInventoryReview } from './saveInventoryReview'
import { enforceVirtualSystemReferences } from '../application/virtualSystemReferences'

const protocols = Assets.fields.find(
  (field): field is SelectField => 'name' in field && field.name === 'protocols',
)!

export const VirtualSystems: CollectionConfig = {
  slug: 'virtual-systems',
  endpoints: [
    {
      handler: saveInventoryReview('virtual-systems'),
      method: 'post',
      path: '/:id/inventory-review',
      custom: {
        openapi: {
          summary: 'Save inventory review corrections',
          description:
            'Saves reviewed inventory field values for one virtual system. Requires site write access; createRule is always rejected for virtual systems. JSON body up to 512 KiB.',
          security: [{ PayloadToken: [] }],
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['updatedAt', 'changes'],
                  properties: {
                    updatedAt: { type: 'string', format: 'date-time' },
                    changes: {
                      type: 'object',
                      description: 'Allowlisted inventory fields with reviewed values',
                    },
                    criticality: { type: ['string', 'null'], description: 'Manual tag ID or null' },
                  },
                },
              },
            },
          },
          responses: {
            '200': { description: 'Review saved ({saved:true})' },
            '400': { description: 'Invalid fields, including createRule' },
            '403': { description: 'Scanner principal or no site write access' },
            '409': { description: 'Stale updatedAt' },
            '413': { description: 'Body larger than 512 KiB' },
          },
        },
      },
    },
  ],
  labels: { singular: 'Virtual system', plural: 'Virtual systems' },
  trash: true,
  access: {
    create: canCreateSiteDocument,
    read: canReadSiteDocuments,
    update: canWriteSiteDocuments,
    delete: canWriteSiteDocuments,
  },
  admin: {
    group: 'Device identity',
    useAsTitle: 'name',
    defaultColumns: ['name', 'site', 'assetClass', 'hostname', 'lifecycle'],
    description:
      'Manually documented virtual systems. They do not participate in physical hardware identity or discovery.',
  },
  fields: [
    { name: 'name', type: 'text', required: true },
    {
      name: 'site',
      type: 'relationship',
      relationTo: 'sites',
      filterOptions: filterWritableSites,
      required: true,
      index: true,
    },
    { name: 'assetClass', label: 'Asset class', type: 'relationship', relationTo: 'asset-classes' },
    { name: 'assetOwner', label: 'Asset owner', type: 'text' },
    { name: 'location', label: 'Physical location', type: 'text' },
    {
      name: 'manualTags',
      label: 'Manual tags',
      type: 'relationship',
      relationTo: 'tags',
      hasMany: true,
      filterOptions: { manual: { equals: true } },
    },
    { name: 'description', type: 'textarea' },
    { name: 'notes', type: 'textarea' },
    {
      name: 'lifecycle',
      type: 'select',
      defaultValue: 'active',
      options: ['active', 'retired'],
    },
    { name: 'ipAddress', label: 'IP address', type: 'text', validate: validateIPAddress },
    {
      name: 'macAddress',
      label: 'MAC address',
      type: 'text',
      validate: validateMACAddress,
      hooks: { beforeValidate: [({ value }) => (value ? normalizeMAC(value) : value)] },
    },
    { name: 'vendor', label: 'Manufacturer', type: 'text' },
    { name: 'model', type: 'text' },
    { name: 'serialNumber', label: 'Serial number', type: 'text' },
    { name: 'operatingSystem', label: 'Operating system', type: 'text' },
    { name: 'firmwareVersion', label: 'Firmware version', type: 'text' },
    { name: 'softwareVersion', label: 'Software version', type: 'text' },
    { ...protocols },
    {
      name: 'services',
      label: 'Ports / services',
      type: 'array',
      maxRows: 2000,
      fields: [
        { name: 'transport', type: 'select', options: ['tcp', 'udp', 'ethernet'], required: true },
        {
          name: 'port',
          type: 'number',
          min: 0,
          max: 65535,
          validate: ((value, options) =>
            value != null && !Number.isInteger(value)
              ? 'Enter a whole port number.'
              : validateNumber(value, options)) satisfies NumberFieldSingleValidation,
        },
        { name: 'protocol', type: 'text', required: true },
        { name: 'address', type: 'text', validate: validateIPAddress },
      ],
    },
    {
      name: 'vlans',
      label: 'VLANs',
      type: 'array',
      maxRows: 4096,
      fields: [
        { name: 'interface', type: 'text', required: true },
        {
          name: 'idNumber',
          label: 'VLAN ID',
          type: 'number',
          required: true,
          min: 0,
          max: 4095,
          validate: ((value, options) =>
            value != null && !Number.isInteger(value)
              ? 'Enter a whole VLAN ID.'
              : validateNumber(value, options)) satisfies NumberFieldSingleValidation,
        },
      ],
    },
    {
      name: 'customFields',
      label: 'Custom fields',
      type: 'json',
      admin: {
        components: { Field: '@/components/CustomAssetFields' },
        disableListFilter: true,
      },
    },
    ...inventoryFields,
  ],
  hooks: {
    beforeChange: [enforceWritableSite, enforceVirtualSystemReferences, sanitizeCustomFieldValues],
  },
}
