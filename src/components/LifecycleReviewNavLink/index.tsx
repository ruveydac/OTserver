'use client'

import { useConfig } from '@payloadcms/ui'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'

const LifecycleReviewNavLink = () => {
  const pathname = usePathname()
  const [inventoryNav, setInventoryNav] = useState<HTMLElement | null>(null)
  const {
    config: {
      routes: { admin },
    },
  } = useConfig()
  const href = `${admin}/lifecycle-review`

  useEffect(() => {
    // shortcut: relies on Payload's NavGroup markup; replace with a custom Nav if it changes.
    const inventoryContent =
      document
        .getElementById('nav-group-OT inventory')
        ?.querySelector<HTMLElement>('.nav-group__content') ?? null
    if (inventoryContent) Promise.resolve().then(() => setInventoryNav(inventoryContent))
  }, [])

  if (!inventoryNav) return null

  return createPortal(
    <>
      <Link
        aria-current={pathname === href ? 'page' : undefined}
        className="nav__link"
        href={href}
        prefetch={false}
      >
        {pathname === href && <div className="nav__link-indicator" />}
        <span className="nav__link-label">Lifecycle review</span>
      </Link>
      <Link
        aria-current={pathname === `${admin}/reports` ? 'page' : undefined}
        className="nav__link"
        href={`${admin}/reports`}
        prefetch={false}
      >
        {pathname === `${admin}/reports` && <div className="nav__link-indicator" />}
        <span className="nav__link-label">Reports</span>
      </Link>
    </>,
    inventoryNav,
  )
}

export default LifecycleReviewNavLink
