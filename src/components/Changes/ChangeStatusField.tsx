'use client'

import { SelectField, useDocumentInfo, useFormFields } from '@payloadcms/ui'
import type { SelectFieldClientComponent } from 'payload'
import { changeStatuses, changeTransitions, type ChangeStatus } from '@/domain/changes'

const ChangeStatusField: SelectFieldClientComponent = (props) => {
  const { id } = useDocumentInfo()
  const initial = useFormFields(([fields]) => fields[props.path]?.initialValue)
  const current = changeStatuses.find(({ value }) => value === initial)?.value ?? 'draft'
  const allowed: readonly ChangeStatus[] = id ? [current, ...changeTransitions[current]] : [current]
  return (
    <SelectField
      {...props}
      field={{
        ...props.field,
        options: changeStatuses.filter(({ value }) => allowed.includes(value)),
      }}
    />
  )
}

export default ChangeStatusField
