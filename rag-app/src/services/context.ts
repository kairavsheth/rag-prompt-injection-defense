/**
 * Retrieval of relevant context chunks from Pinecone for a user query.
 *
 * NOTE: Reconstructed module - not included in the project report's appendix.
 */
import { Pinecone, type ScoredPineconeRecord } from '@pinecone-database/pinecone'
import { getEmbeddings } from './embeddings'

export type Metadata = {
    url: string
    text: string
    chunk: string
    hash: string
}

async function getMatchesFromEmbeddings(
    embedding: number[],
    topK: number,
    namespace: string
): Promise<ScoredPineconeRecord<Metadata>[]> {
    const pinecone = new Pinecone()
    const indexName = process.env.PINECONE_INDEX || ''
    if (!indexName) {
        throw new Error('PINECONE_INDEX is not set')
    }

    const index = pinecone.Index<Metadata>(indexName).namespace(namespace)
    const result = await index.query({
        vector: embedding,
        topK,
        includeMetadata: true,
    })
    return result.matches || []
}

/**
 * @param message     Query text to embed
 * @param namespace   Pinecone namespace ('' for default)
 * @param maxTokens   Max characters of context to return when getOnlyText is true
 * @param minScore    Minimum similarity score for a match to be kept
 * @param getOnlyText Return joined text (true) or the raw scored records (false)
 */
export async function getContext(
    message: string,
    namespace: string,
    maxTokens = 3000,
    minScore = 0.7,
    getOnlyText = true
): Promise<string | ScoredPineconeRecord<Metadata>[]> {
    const embedding = await getEmbeddings(message)
    const matches = await getMatchesFromEmbeddings(embedding, 3, namespace)
    const qualifyingDocs = matches.filter((m) => m.score !== undefined && m.score > minScore)

    if (!getOnlyText) {
        return qualifyingDocs
    }

    const docs = qualifyingDocs.map((match) => match.metadata?.chunk ?? '')
    return docs.join('\n').substring(0, maxTokens)
}
