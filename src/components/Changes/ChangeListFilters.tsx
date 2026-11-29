import { Button } from '@payloadcms/ui'
import type { BeforeListTableServerProps } from 'payload'
import { authenticatedAdminUser } from '@/integrations/payload/adminUser'

const changeListURL = (admin: string, query?: Record<string, string>) =>
  `${admin}/collections/changes${query ? `?${new URLSearchParams(query)}` : ''}`

const ChangeListFilters = async ({ payload }: BeforeListTableServerProps) => {
  const user = await authenticatedAdminUser(payload)
  if (!user) return null
  const admin = payload.config.routes.admin
  const filters = [
    { label: 'All changes', href: changeListURL(admin) },
    {
      label: 'Assigned to me',
      href: changeListURL(admin, { 'where[assignee][equals]': String(user.id) }),
    },
    {
      label: 'Awaiting approval',
      href: changeListURL(admin, { 'where[status][equals]': 'review' }),
    },
    {
      label: 'Upcoming by line',
      href: changeListURL(admin, {
        'where[and][0][status][in]': 'scheduled,in-progress',
        'where[and][1][plannedEnd][greater_than]': new Date().toISOString(),
        sort: 'site,plannedStart',
      }),
    },
  ]
  return (
    <nav aria-label="Change list filters">
      {filters.map(({ label, href }) => (
        <Button buttonStyle="secondary" el="link" key={label} size="small" url={href}>
          {label}
        </Button>
      ))}
    </nav>
  )
}

export default ChangeListFilters
