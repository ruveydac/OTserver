'use client'

import { SelectInput, useConfig, useField, useFormFields } from '@payloadcms/ui'
import type { TextFieldClientComponent } from 'payload'
import { useEffect, useState } from 'react'

type Candidate = { id: string; name: string }

const ChangeAssigneeField: TextFieldClientComponent = ({ field, path, readOnly }) => {
  const {
    config: {
      routes: { api },
    },
  } = useConfig()
  const { setValue, showError, value } = useField<string | null>({ path })
  const site = useFormFields(([fields]) => fields.site?.value)
  const savedName = useFormFields(([fields]) => fields.assigneeName?.value)
  const [result, setResult] = useState<{ site: string; candidates: Candidate[]; error?: boolean }>()
  const siteID = typeof site === 'string' ? site : ''
  const current = result?.site === siteID ? result : undefined

  useEffect(() => {
    if (!siteID || readOnly) return
    const controller = new AbortController()
    void fetch(`${api}/changes/assignees?site=${encodeURIComponent(siteID)}`, {
      signal: controller.signal,
      cache: 'no-store',
    })
      .then((res) => {
        if (!res.ok) throw new Error()
        return res.json() as Promise<Candidate[]>
      })
      .then((candidates) => setResult({ site: siteID, candidates }))
      .catch(() => {
        if (!controller.signal.aborted) setResult({ site: siteID, candidates: [], error: true })
      })
    return () => controller.abort()
  }, [api, readOnly, siteID])

  const options = (current?.candidates ?? []).map(({ id, name }) => ({ label: name, value: id }))
  if (value && !options.some((option) => option.value === value))
    options.unshift({
      label: typeof savedName === 'string' && savedName ? savedName : value,
      value,
    })

  return (
    <>
      <SelectInput
        label={field.label}
        isClearable
        name={path}
        onChange={(selected) =>
          setValue(Array.isArray(selected) ? null : String(selected?.value ?? '') || null)
        }
        options={options}
        path={path}
        placeholder="Select an assignee"
        readOnly={readOnly || !current || current.error}
        showError={showError}
        value={value ?? undefined}
      />
      {!readOnly && !siteID ? <p>Select a production site first.</p> : null}
      {!readOnly && siteID && !current ? <p role="status">Loading eligible assignees…</p> : null}
      {!readOnly && current?.error ? (
        <p role="alert">Could not load assignees. Reload the page to try again.</p>
      ) : null}
      {!readOnly && current && !current.error && current.candidates.length === 0 ? (
        <p>No users have write access to this site.</p>
      ) : null}
      {!readOnly &&
      current &&
      !current.error &&
      value &&
      !current.candidates.some(({ id }) => id === value) ? (
        <p>
          The saved assignee no longer has write access. Select a new assignee before proceeding.
        </p>
      ) : null}
    </>
  )
}

export default ChangeAssigneeField
