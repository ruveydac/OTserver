'use client'

import { NavGroup, useConfig } from '@payloadcms/ui'
import Link from 'next/link'
import { usePathname } from 'next/navigation'

const LifecycleReviewNavLink = () => {
  const pathname = usePathname()
  const {
    config: {
      routes: { admin },
    },
  } = useConfig()
  const href = `${admin}/lifecycle-review`

  return (
    <NavGroup label="Review">
      <Link className="nav__link" href={href} prefetch={false}>
        {pathname === href && <div className="nav__link-indicator" />}
        <span className="nav__link-label">Lifecycle review</span>
      </Link>
      <Link className="nav__link" href={`${admin}/reports`} prefetch={false}>
        {pathname === `${admin}/reports` && <div className="nav__link-indicator" />}
        <span className="nav__link-label">Reports</span>
      </Link>
    </NavGroup>
  )
}

export default LifecycleReviewNavLink
