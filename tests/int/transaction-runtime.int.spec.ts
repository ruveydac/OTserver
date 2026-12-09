import { describe, expect, it, vi } from 'vitest'
import type { PayloadRequest } from 'payload'

import { inTransaction } from '../../src/integrations/payload/transactions'

const mockRequest = (rollback: () => Promise<unknown>) =>
  ({
    transactionID: undefined,
    context: {},
    payload: {
      db: {
        beginTransaction: vi.fn(async () => 'tx-1'),
        commitTransaction: vi.fn(async () => undefined),
        rollbackTransaction: vi.fn(rollback),
      },
      find: vi.fn(async () => ({ docs: [] })),
      logger: { error: vi.fn() },
    },
  }) as unknown as PayloadRequest

describe('inTransaction', () => {
  it('rethrows the original error when the rollback itself fails', async () => {
    const req = mockRequest(async () => {
      throw new Error('rollback boom')
    })
    await expect(
      inTransaction(req, async () => {
        throw new Error('original boom')
      }),
    ).rejects.toThrow('original boom')
    expect(req.payload.logger.error).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'transaction.rollback-failed' }),
    )
    expect(req.transactionID).toBeUndefined()
  })

  it('commits successful work and clears the transaction state', async () => {
    const req = mockRequest(async () => undefined)
    await expect(inTransaction(req, async () => 'done')).resolves.toBe('done')
    expect(req.payload.db.commitTransaction).toHaveBeenCalled()
    expect(req.payload.db.rollbackTransaction).not.toHaveBeenCalled()
    expect(req.transactionID).toBeUndefined()
    expect(req.context.startedTransaction).toBeUndefined()
  })
})
