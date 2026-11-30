'use client'

import { Button, SelectInput } from '@payloadcms/ui'
import { useState } from 'react'

export default function SitePicker({
  action,
  selected,
  sites,
}: {
  action: string
  selected?: string
  sites: { value: string; label: string }[]
}) {
  const [site, setSite] = useState(selected || '')

  return (
    <form className="lifecycle-review__site" action={action} method="get">
      <SelectInput
        label="Site"
        name="site-choice"
        path="site-choice"
        options={sites}
        value={site}
        onChange={(option) => setSite(Array.isArray(option) ? '' : String(option?.value || ''))}
        placeholder="Select a site"
      />
      <input type="hidden" name="site" value={site} />
      <Button disabled={!site} margin={false} type="submit">
        {selected ? 'Change site' : 'Start review'}
      </Button>
    </form>
  )
}
