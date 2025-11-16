/**
 * Upserts vectors to Pinecone in fixed-size batches to stay within
 * request size and rate limits.
 *
 * NOTE: Reconstructed module - not included in the project report's appendix.
 */
import type { Index, PineconeRecord } from '@pinecone-database/pinecone'

const sliceIntoChunks = <T>(items: T[], chunkSize: number): T[][] =>
    Array.from({ length: Math.ceil(items.length / chunkSize) }, (_, i) =>
        items.slice(i * chunkSize, (i + 1) * chunkSize)
    )

export async function chunkedUpsert(
    index: Index,
    vectors: PineconeRecord[],
    namespace: string,
    chunkSize = 10
): Promise<boolean> {
    const batches = sliceIntoChunks(vectors, chunkSize)
    const target = index.namespace(namespace)

    const results = await Promise.allSettled(batches.map((batch) => target.upsert(batch)))
    const failures = results.filter((r) => r.status === 'rejected')
    if (failures.length > 0) {
        console.error(`chunkedUpsert: ${failures.length}/${batches.length} batches failed`, failures)
        throw new Error('Failed to upsert some vectors to Pinecone')
    }
    return true
}
