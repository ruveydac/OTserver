import { APIError, JobCancelledError, type JobsConfig } from 'payload'
import { adminOnly, hideFromNonAdmins } from '../access/authorization'
import { executeQueuedImport } from '../application/queuedImports'
import { runMaintenance } from './maintenance'
import { safeFailure, transientFailure } from './errors'
import { currentWorker } from '../integrations/payload/workerContext'
import { reapplyAssetClassRules } from '../collections/AssetClasses'
import { reapplyAssetTags } from '../tags/assign'
import { executeFeedUpdate } from '../vulnerabilities/actions'
import { executeScheduledVulnerabilityFeedSync } from '../vulnerabilities/feeds'
import { feedSources } from '../vulnerabilities/sources'
import { activeCatalog } from '../metadata/runtime'
import { executeOtterReleaseSync, OTTER_RELEASE_SYNC_TASK } from '../otter/releaseSync'
import { executePassiveStatus, PASSIVE_JOB_TASK, type PassiveJobInput } from '../otter/passive'
import { executeMetadataSync, METADATA_SYNC_TASK } from '../metadata/sync'

export const jobs: JobsConfig = {
  access: { run: () => false, queue: () => false, cancel: () => false },
  autoRun: [],
  deleteJobOnComplete: false,
  // Payload's queue engine writes atomic operators such as `{ log: { $push: entry } }`.
  // Routing those internal writes through collection hooks makes the local API validate the
  // operator object as a Log value and rejects failed-job bookkeeping. Application-level job
  // effects remain audited; the generated jobs collection is operational metadata.
  runHooks: false,
  jobsCollectionOverrides: ({ defaultJobsCollection }) => ({
    ...defaultJobsCollection,
    access: { create: () => false, update: () => false, delete: () => false, read: adminOnly },
    admin: { ...defaultJobsCollection.admin, group: 'Operations', hidden: hideFromNonAdmins },
    indexes: [
      ...(defaultJobsCollection.indexes || []),
      { fields: ['queue', 'processing', 'hasError', 'completedAt', 'createdAt'] },
    ],
  }),
  tasks: [
    {
      slug: METADATA_SYNC_TASK,
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 60_000 } },
      inputSchema: [{ name: 'version', type: 'number', required: true }],
      outputSchema: [{ name: 'updated', type: 'checkbox', required: true }],
      handler: async ({ input, req }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'maintenance')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        try {
          return { output: await executeMetadataSync(req.payload) }
        } catch (error) {
          if (transientFailure(error)) throw new Error(safeFailure(error))
          if ((error as { status?: number }).status === 503) throw error
          throw new JobCancelledError(
            error instanceof APIError ? error.message : safeFailure(error),
          )
        }
      },
    },
    {
      slug: OTTER_RELEASE_SYNC_TASK,
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 60_000 } },
      inputSchema: [
        { name: 'version', type: 'number', required: true },
        { name: 'submittedBy', type: 'text' },
      ],
      outputSchema: [
        { name: 'imported', type: 'number' },
        { name: 'skipped', type: 'number' },
      ],
      handler: async ({ input, req }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'maintenance')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        try {
          return { output: await executeOtterReleaseSync(req.payload, input) }
        } catch (error) {
          if (transientFailure(error)) throw new Error(safeFailure(error))
          if ((error as { status?: number }).status === 503) throw error
          throw new JobCancelledError(
            error instanceof APIError ? error.message : safeFailure(error),
          )
        }
      },
    },
    {
      slug: 'vulnerability-feed-sync-v1',
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 30_000 } },
      inputSchema: [
        { name: 'version', type: 'number', required: true },
        { name: 'method', type: 'select', options: ['online', 'offline'], required: true },
        { name: 'submittedBy', type: 'text', required: true },
        {
          name: 'source',
          type: 'select',
          options: feedSources.map(({ value, label }) => ({ value, label })),
        },
        { name: 'batchID', type: 'text' },
        { name: 'uploadIDs', type: 'json' },
        { name: 'customCsafFeeds', type: 'json' },
        { name: 'skipMissing', type: 'checkbox' },
      ],
      handler: async ({ input, job, req }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'maintenance')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        try {
          await executeFeedUpdate(req.payload, input, job.id)
        } catch (error) {
          if (error instanceof JobCancelledError) throw error
          if (!transientFailure(error)) throw new JobCancelledError(safeFailure(error))
          throw error
        }
        return { output: {} }
      },
    },
    {
      slug: 'vulnerability-feed-auto-sync-v1',
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 30_000 } },
      inputSchema: [{ name: 'version', type: 'number', required: true }],
      handler: async ({ input, job, req }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'maintenance')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        try {
          await executeScheduledVulnerabilityFeedSync(req.payload, job.id)
        } catch (error) {
          if (error instanceof JobCancelledError) throw error
          if (!transientFailure(error)) throw new JobCancelledError(safeFailure(error))
          throw error
        }
        return { output: {} }
      },
    },
    {
      slug: 'import-v1',
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 5000 } },
      inputSchema: [
        { name: 'version', type: 'number', required: true },
        { name: 'importID', type: 'text', required: true },
      ],
      handler: async ({ input, req, job }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'imports')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        try {
          await executeQueuedImport(
            req.payload,
            input.importID,
            String(job.id),
            job.totalTried || 0,
          )
        } catch (error) {
          if ((error as { status?: number }).status === 400)
            throw new JobCancelledError((error as Error).message)
          throw error
        }
        return { output: {} }
      },
    },
    {
      slug: PASSIVE_JOB_TASK,
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 5000 } },
      inputSchema: [
        { name: 'version', type: 'number', required: true },
        { name: 'scannerID', type: 'text', required: true },
        { name: 'batchID', type: 'text', required: true },
        { name: 'digest', type: 'text', required: true },
        { name: 'batch', type: 'json', required: true },
      ],
      handler: async ({ input, req }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'imports')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        try {
          await executePassiveStatus(req.payload, input as unknown as PassiveJobInput)
        } catch (error) {
          if (transientFailure(error)) throw error
          const status = (error as { status?: number }).status
          if (status === 400 || status === 403 || status === 409)
            throw new JobCancelledError(
              error instanceof APIError ? error.message : safeFailure(error),
            )
          throw error
        }
        return { output: {} }
      },
    },
    {
      slug: 'maintenance-v1',
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 30_000 } },
      inputSchema: [{ name: 'version', type: 'number', required: true }],
      handler: async ({ input, req, job }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'maintenance')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        const started = Date.now()
        try {
          await runMaintenance(req.payload)
        } catch (error) {
          const sanitized = safeFailure(error)
          req.payload.logger.warn({
            event: 'maintenance.failed',
            jobID: job.id,
            attempt: (job.totalTried || 0) + 1,
            durationMs: Date.now() - started,
            error: sanitized,
          })
          if (!transientFailure(error)) throw new JobCancelledError(sanitized)
          throw new Error(sanitized)
        }
        req.payload.logger.info({
          event: 'maintenance.completed',
          jobID: job.id,
          attempt: (job.totalTried || 0) + 1,
          durationMs: Date.now() - started,
        })
        return { output: {} }
      },
    },
    {
      slug: 'reapply-asset-classes-v1',
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 5000 } },
      inputSchema: [
        { name: 'version', type: 'number', required: true },
        { name: 'assetClassID', type: 'text', required: true },
        { name: 'catalogRevision', type: 'text' },
      ],
      handler: async ({ input, req, job }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'maintenance')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        const snapshot = await activeCatalog(req.payload, req)
        if (
          'catalogRevision' in input &&
          input.catalogRevision &&
          input.catalogRevision !== snapshot.revision
        )
          throw new JobCancelledError(
            'The worker metadata catalog differs from the queued revision. A newer import queues its own reclassification.',
          )
        req.context.deviceMetadataCatalog = snapshot
        const started = Date.now()
        try {
          const result = await reapplyAssetClassRules(req)
          req.payload.logger.info({
            event: 'asset-classes.reapplied',
            assetClassID: input.assetClassID,
            jobID: job.id,
            durationMs: Date.now() - started,
            ...result,
          })
        } catch (error) {
          const sanitized = safeFailure(error)
          req.payload.logger.warn({
            event: 'asset-classes.reapply-failed',
            assetClassID: input.assetClassID,
            jobID: job.id,
            durationMs: Date.now() - started,
            error: sanitized,
          })
          if (!transientFailure(error)) throw new JobCancelledError(sanitized)
          throw new Error(sanitized)
        } finally {
          delete req.context.deviceMetadataCatalog
        }
        return { output: {} }
      },
    },
    {
      slug: 'reapply-asset-tags-v1',
      retries: { attempts: 2, backoff: { type: 'exponential', delay: 5000 } },
      inputSchema: [{ name: 'version', type: 'number', required: true }],
      handler: async ({ input, req, job }) => {
        if (input.version !== 1 || currentWorker()?.queue !== 'maintenance')
          throw new JobCancelledError('Unsupported worker input or execution context.')
        const started = Date.now()
        try {
          const result = await reapplyAssetTags(req)
          req.payload.logger.info({
            event: 'asset-tags.reapplied',
            jobID: job.id,
            durationMs: Date.now() - started,
            ...result,
          })
        } catch (error) {
          const sanitized = safeFailure(error)
          req.payload.logger.warn({
            event: 'asset-tags.reapply-failed',
            jobID: job.id,
            durationMs: Date.now() - started,
            error: sanitized,
          })
          if (!transientFailure(error)) throw new JobCancelledError(sanitized)
          throw new Error(sanitized)
        }
        return { output: {} }
      },
    },
  ],
}
