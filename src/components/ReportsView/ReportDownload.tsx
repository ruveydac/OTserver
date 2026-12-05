'use client'

import { Banner, Button } from '@payloadcms/ui'
import { useState } from 'react'

export default function ReportDownload({
  href,
  filename,
  children,
}: {
  href: string
  filename: string
  children: string
}) {
  const [exporting, setExporting] = useState(false)
  const [error, setError] = useState('')
  const [downloaded, setDownloaded] = useState(false)

  const download = async () => {
    setExporting(true)
    setError('')
    setDownloaded(false)
    try {
      const response = await fetch(href)
      if (!response.ok) throw new Error('Export failed')
      const url = URL.createObjectURL(await response.blob())
      try {
        const link = document.createElement('a')
        link.download = filename
        link.href = url
        link.click()
      } finally {
        URL.revokeObjectURL(url)
      }
      setDownloaded(true)
    } catch {
      setError('Could not download the report. Check your connection and try again.')
    } finally {
      setExporting(false)
    }
  }

  return (
    <div className="reports__download">
      <Button buttonStyle="secondary" disabled={exporting} onClick={() => void download()}>
        {exporting ? 'Preparing CSV…' : children}
      </Button>
      <div role="status" aria-live="polite">
        {exporting ? 'Preparing your report.' : downloaded ? 'Report downloaded.' : ''}
      </div>
      {error ? (
        <div role="alert">
          <Banner type="error">{error}</Banner>
        </div>
      ) : null}
    </div>
  )
}
