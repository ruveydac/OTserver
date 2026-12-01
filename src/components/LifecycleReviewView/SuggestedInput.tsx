'use client'

import { ReactSelect } from '@payloadcms/ui'
import { useState } from 'react'

type Option = { value: string; label: string }

export default function SuggestedInput({
  label,
  name,
  value,
  options,
  onChange,
  multiple = false,
  readOnly,
  description,
}: {
  label: string
  name: string
  value: string
  options: Option[]
  onChange: (value: string) => void
  multiple?: boolean
  readOnly: boolean
  description?: string
}) {
  const [editing, setEditing] = useState(false)
  const [search, setSearch] = useState('')
  const selected = (multiple ? value.split('\n').filter(Boolean) : value ? [value] : []).map(
    (value) => options.find((option) => option.value === value) || { value, label: value },
  )
  const custom = search.trim()
  const choices =
    multiple &&
    custom &&
    ![...options, ...selected].some(({ value, label }) =>
      [value, label].some((text) => text.toLowerCase() === custom.toLowerCase()),
    )
      ? [...options, { value: custom, label: `Add "${custom}"` }]
      : options

  return (
    <div className="lifecycle-review__control field-type">
      <label htmlFor={`review-${name}`}>{label}</label>
      <ReactSelect
        {...{
          openMenuOnFocus: true,
          tabSelectsValue: false,
          'aria-describedby': description ? `review-${name}-description` : undefined,
          inputValue: multiple ? search : editing ? value : '',
          controlShouldRenderValue: multiple || !editing,
          onFocus: () => setEditing(true),
          onBlur: () => setEditing(false),
          onInputChange: (text: string, event?: { action: string }) => {
            if (multiple) setSearch(text)
            else if (event?.action === 'input-change') {
              setEditing(true)
              onChange(text)
            }
          },
        }}
        inputId={`review-${name}`}
        disabled={readOnly}
        isMulti={multiple}
        options={choices}
        value={multiple ? selected : selected[0] || []}
        onChange={(selection) => {
          setEditing(false)
          setSearch('')
          const values = (Array.isArray(selection) ? selection : selection ? [selection] : [])
            .map(({ value }) => String(value).trim())
            .filter(Boolean)
          onChange([...new Set(values)].join('\n'))
        }}
        placeholder={multiple ? 'Select or type a value' : 'Type or select a value'}
      />
      {description ? <small id={`review-${name}-description`}>{description}</small> : null}
    </div>
  )
}
