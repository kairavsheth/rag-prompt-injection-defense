/**
 * Embedding generation via the OpenAI embeddings API.
 *
 * Uses plain fetch so it works in both the Edge runtime (ingest route)
 * and the Node runtime (chat route).
 *
 * NOTE: Reconstructed module - not included in the project report's appendix.
 */

const EMBEDDING_MODEL = process.env.OPENAI_EMBEDDING_MODEL || 'text-embedding-ada-002'

export async function getEmbeddings(input: string): Promise<number[]> {
    const apiKey = process.env.OPENAI_API_KEY
    if (!apiKey) {
        throw new Error('OPENAI_API_KEY is not set')
    }

    const response = await fetch('https://api.openai.com/v1/embeddings', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
            model: EMBEDDING_MODEL,
            input: input.replace(/\n/g, ' '),
        }),
    })

    if (!response.ok) {
        throw new Error(`Embedding request failed: ${response.status} ${await response.text()}`)
    }

    const result = await response.json()
    return result.data[0].embedding as number[]
}
