import { ReadableStream, TextEncoderStream } from 'node:stream/web'
import { parseParams, type PayloadHandler } from 'payload'
import { reportAssetColumns, reportAssets } from '../reports/assets'

export const csvCell = (value: unknown): string => {
  if (value === null || value === undefined) return ''
  const text = Array.isArray(value)
    ? value
        .map((entry) =>
          entry !== null && typeof entry === 'object' ? JSON.stringify(entry) : String(entry),
        )
        .join(';')
    : typeof value === 'object'
      ? JSON.stringify(value)
      : String(value)
  const safe = /^\s*[=+\-@]/.test(text) ? `'${text}` : text
  return /[",;\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe
}

export const exportAssetsCSV: PayloadHandler = async (req) => {
  const { where } = parseParams(req.query)
  const cutoff = new Date().toISOString()

  const keys = await reportAssetColumns(req, cutoff, where)
  const stream = ReadableStream.from(
    (async function* () {
      yield `\uFEFF${keys.map(csvCell).join(',')}\r\n`
      for await (const { row } of reportAssets(req, cutoff, true, where))
        yield `${keys.map((column) => csvCell(row[column])).join(',')}\r\n`
    })(),
  ).pipeThrough(new TextEncoderStream())

  return new Response(stream as unknown as BodyInit, {
    headers: {
      'Cache-Control': 'no-store',
      'Content-Disposition': `attachment; filename="assets-diagnostic-${cutoff.slice(0, 10)}.csv"`,
      'Content-Type': 'text/csv; charset=utf-8',
    },
  })
}
