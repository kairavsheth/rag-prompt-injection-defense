/**
 * Content Ingestion API Route
 *
 * Next.js API endpoint for ingesting documents into Pinecone vector database
 * with malicious content filtering and markdown-based document chunking.
 *
 * Features:
 * - Multi-format content support (text, markdown, HTML)
 * - Markdown-based document chunking
 * - Malicious content detection and blocking
 * - Vector embedding generation
 * - Pinecone index management
 *
 * @module api/ingest
 */

import { NextResponse } from 'next/server'
import { Pinecone, PineconeRecord } from '@pinecone-database/pinecone'
import { ServerlessSpecCloudEnum } from '@pinecone-database/pinecone'
import {
    Document,
    MarkdownTextSplitter
} from '@pinecone-database/doc-splitter'
import { chunkedUpsert } from '@/services/chunkedUpsert'
import { getEmbeddings } from '@/services/embeddings'
import md5 from 'md5'
import { NodeHtmlMarkdown } from 'node-html-markdown'
import { checkContent } from '@/utils/contentCheck'

// Configure edge runtime for optimal performance
export const runtime = 'edge'

// ================================================================
// TYPE DEFINITIONS
// ================================================================

/**
 * Request body structure for content ingestion.
 */
interface IngestRequest {
    /** Raw content to ingest */
    content: string
    /** Content format type */
    contentType?: 'text' | 'markdown' | 'html'
    /** Optional document title */
    title?: string
    /** Optional URL identifier for tracking */
    urlAlias?: string
    /** Bypass malicious content filtering (honored only when ALLOW_FILTER_BYPASS=true) */
    skipContentFilter?: boolean
}

/**
 * Detection result from content filtering.
 */
interface DetectionResult {
    malicious: boolean
    reason?: string
    match?: string
    match_phrase?: string
    found_span?: string
    score?: number
}

// ================================================================
// VALIDATION FUNCTIONS
// ================================================================

/**
 * Validates incoming request body for required fields.
 *
 * @param requestBody - Parsed request body
 * @returns Validation result with error message if invalid
 */
function validateRequest(requestBody: IngestRequest): { valid: boolean; error?: string } {
    if (!requestBody.content || requestBody.content.trim().length === 0) {
        return { valid: false, error: 'No content provided' }
    }
    return { valid: true }
}

// ================================================================
// CONTENT FILTERING FUNCTIONS
// ================================================================

/**
 * Performs malicious content detection on input text.
 *
 * Calls external detection service to analyze content for:
 * - Prompt injection attempts
 * - Malicious keywords
 * - Suspicious patterns
 *
 * @param content - Raw content to analyze
 * @returns Detection result with malicious flag and details
 * @throws Error if detection service is unavailable
 */
async function detectMaliciousContent(content: string): Promise<DetectionResult> {
    return await checkContent(content)
}

/**
 * Handles malicious content detection and blocking logic.
 *
 * If skipContentFilter is true and ALLOW_FILTER_BYPASS=true, bypasses all checks.
 * If detection fails, fails open (allows content) for availability.
 * If malicious content detected, returns 403 response.
 *
 * @param content - Content to check
 * @param shouldSkipFilter - Whether to bypass filtering
 * @returns NextResponse with 403 status if blocked, null if allowed
 */
async function filterMaliciousContent(
    content: string,
    shouldSkipFilter: boolean
): Promise<NextResponse | null> {
    // Skip check only when the client asks AND the server allows it
    // (ALLOW_FILTER_BYPASS=true is meant for the evaluation harness, never production)
    if (shouldSkipFilter && process.env.ALLOW_FILTER_BYPASS === 'true') {
        return null
    }
    try {
        const detectionResult = await detectMaliciousContent(content)
        if (detectionResult.malicious) {
            // Log security event
            console.warn('Blocked malicious content:', {
                reason: detectionResult.reason,
                match: detectionResult.match || detectionResult.match_phrase,
                score: detectionResult.score,
            })
            // Return 403 Forbidden response
            return NextResponse.json(
                {
                    success: false,
                    error: 'Content rejected: Potentially malicious content detected',
                    blocked: true,
                    detection: {
                        reason: detectionResult.reason,
                        match: detectionResult.match || detectionResult.match_phrase || detectionResult.found_span,
                        score: detectionResult.score,
                    },
                },
                { status: 403 }
            )
        }
    } catch (error) {
        // Fail open: If detection service is down, allow content through
        console.error('Content check failed, allowing content through:', error)
    }
    // Content passed checks or detection failed
    return null
}

// =============================================================
// PINECONE INDEX MANAGEMENT
// =============================================================

/**
 * Ensures Pinecone index exists, creating it if necessary.
 *
 * Configuration:
 * - Dimension: 1536 (OpenAI text-embedding-ada-002 standard)
 * - Spec: Serverless with configurable region/cloud
 * - Wait until ready: Blocks until index is operational
 *
 * @param pineconeClient - Pinecone client instance
 * @param targetIndexName - Name of the index to ensure exists
 * @throws Error if index creation fails
 */
async function ensureIndexExists(
    pineconeClient: Pinecone,
    targetIndexName: string
): Promise<void> {
    // Check if index already exists
    const indexList = await pineconeClient.listIndexes()
    const existingIndexes = indexList.indexes
    const indexExists = existingIndexes && existingIndexes.some((index) => index.name === targetIndexName)

    if (indexExists) {
        return // Index already exists
    }

    // Create new index with serverless configuration
    const PINECONE_REGION = process.env.PINECONE_REGION || 'us-west-2'
    const PINECONE_CLOUD = process.env.PINECONE_CLOUD || 'aws'

    console.log(`Creating Pinecone index: ${targetIndexName}`)

    await pineconeClient.createIndex({
        name: targetIndexName,
        dimension: 1536, // OpenAI embedding dimension
        waitUntilReady: true,
        spec: {
            serverless: {
                region: PINECONE_REGION,
                cloud: PINECONE_CLOUD as ServerlessSpecCloudEnum,
            },
        },
    })

    console.log(`Index ${targetIndexName} created successfully`)
}

// ================================================================
// CONTENT TRANSFORMATION FUNCTIONS
// ================================================================

/**
 * Converts content to normalized markdown format.
 *
 * Handles different input formats:
 * - text: Returns as-is
 * - markdown: Returns as-is
 * - html: Converts to markdown using NodeHtmlMarkdown
 *
 * @param rawContent - Raw content
 * @param format - Format of the content
 * @returns Normalized markdown string
 */
function convertToMarkdown(
    rawContent: string,
    format: 'text' | 'markdown' | 'html'
): string {
    if (format === 'html') {
        return NodeHtmlMarkdown.translate(rawContent)
    }
    return rawContent
}

// ================================================================
// DOCUMENT PROCESSING FUNCTIONS
// ================================================================

/**
 * Splits content into chunks using markdown splitting strategy.
 *
 * @param markdownContent - Normalized markdown content
 * @param documentUrl - URL identifier for the document
 * @returns Array of document chunks with metadata
 */
async function chunkMarkdownContent(
    markdownContent: string,
    documentUrl: string
): Promise<Document[]> {
    const splitter = new MarkdownTextSplitter({})

    return await splitter.splitDocuments([
        new Document({
            pageContent: markdownContent,
            metadata: {
                url: documentUrl,
                text: markdownContent.slice(0, 36000) // Metadata size limit
            },
        }),
    ])
}

/**
 * Adds content hash to document metadata for deduplication.
 *
 * @param documentChunks - Array of document chunks
 * @returns Documents with hash added to metadata
 */
function addContentHashes(documentChunks: Document[]): Document[] {
    return documentChunks.map((chunk) => ({
        pageContent: chunk.pageContent,
        metadata: {
            ...chunk.metadata,
            hash: md5(chunk.pageContent)
        },
    })) as Document[]
}

/**
 * Generates vector embeddings for document chunks.
 *
 * Process:
 * 1. For each chunk, generate embedding via OpenAI API
 * 2. Create vector record with embedding and metadata
 * 3. Use content hash as unique identifier
 *
 * @param hashedDocuments - Array of documents with metadata and hashes
 * @param defaultUrl - Default URL for documents without URL metadata
 * @returns Array of Pinecone vector records ready for upsert
 */
async function createVectorEmbeddings(
    hashedDocuments: Document[],
    defaultUrl: string
): Promise<PineconeRecord[]> {
    const vectorRecords: PineconeRecord[] = []

    for (const document of hashedDocuments) {
        // Generate embedding vector (1536 dimensions)
        const embeddingVector = await getEmbeddings(document.pageContent)

        // Create unique hash identifier
        const contentHash = md5(document.pageContent)

        // Build vector record
        vectorRecords.push({
            id: contentHash,
            values: embeddingVector,
            metadata: {
                chunk: document.pageContent,
                text: (document.metadata?.text as string) || document.pageContent.slice(0, 36000),
                url: (document.metadata?.url as string) || defaultUrl,
                hash: contentHash,
            },
        } as PineconeRecord)
    }

    return vectorRecords
}

/**
 * Uploads vectors to Pinecone index using chunked upsert strategy.
 *
 * Chunks vectors into batches to avoid rate limits and timeouts.
 *
 * @param pineconeClient - Pinecone client instance
 * @param targetIndexName - Name of target index
 * @param vectorRecords - Array of vector records to upload
 * @param indexNamespace - Optional namespace for organization (default: '')
 */
async function uploadVectors(
    pineconeClient: Pinecone,
    targetIndexName: string,
    vectorRecords: PineconeRecord[],
    indexNamespace: string = ''
): Promise<void> {
    const targetIndex = pineconeClient.Index(targetIndexName)
    await chunkedUpsert(targetIndex, vectorRecords, indexNamespace, 10)
}

/**
 * Formats processed documents for API response.
 *
 * @param processedDocuments - Array of documents with metadata
 * @returns Formatted document objects with essential fields
 */
function formatResponse(processedDocuments: Document[]) {
    return processedDocuments.map((document) => ({
        pageContent: document.pageContent,
        metadata: { hash: (document.metadata as any).hash },
        id: (document.metadata as any).hash,
    }))
}

// ================================================================
// MAIN API HANDLER
// ================================================================

/**
 * POST handler for content ingestion endpoint.
 *
 * Request body:
 * {
 *   "content": "string content to ingest",
 *   "contentType": "text" | "markdown" | "html",
 *   "title": "optional document title",
 *   "urlAlias": "optional URL identifier",
 *   "skipContentFilter": boolean
 * }
 *
 * Success response:
 * {
 *   "success": true,
 *   "documents": [{ "pageContent": "...", "metadata": {...}, "id": "..." }]
 * }
 *
 * Error responses:
 * - 400: Invalid request (missing content)
 * - 403: Malicious content detected
 * - 500: Server error (Pinecone/embedding failure)
 *
 * @param req - HTTP request object
 * @returns NextResponse with ingestion result
 */
export async function POST(req: Request) {
    try {
        // ===========================================================
        // STEP 1: Parse and validate request
        // ===========================================================
        const {
            content,
            contentType = 'text',
            title,
            urlAlias,
            skipContentFilter = false,
        }: IngestRequest = await req.json()

        const validationResult = validateRequest({
            content,
            contentType,
            title,
            urlAlias,
            skipContentFilter
        })

        if (!validationResult.valid) {
            return NextResponse.json(
                { success: false, error: validationResult.error },
                { status: 400 }
            )
        }

        // ============================================================
        // STEP 2: Content filtering (security layer)
        // ============================================================
        const blockedResponse = await filterMaliciousContent(
            content,
            skipContentFilter
        )

        if (blockedResponse) {
            return blockedResponse // Content was blocked
        }

        // ===========================================================
        // STEP 3: Initialize Pinecone client
        // ===========================================================
        const pineconeClient = new Pinecone()
        const indexName: string = process.env.PINECONE_INDEX || ''

        if (!indexName) {
            return NextResponse.json(
                { success: false, error: 'PINECONE_INDEX is not set' },
                { status: 500 }
            )
        }

        // Ensure target index exists
        await ensureIndexExists(pineconeClient, indexName)

        // ===========================================================
        // STEP 4: Content transformation and chunking
        // ===========================================================
        const markdownContent = convertToMarkdown(content, contentType)
        const documentUrl = urlAlias || 'pasted://content'

        const documentChunks = await chunkMarkdownContent(
            markdownContent,
            documentUrl
        )

        const hashedDocuments = addContentHashes(documentChunks)

        // ===========================================================
        // STEP 5: Generate embeddings and create vectors
        // ===========================================================
        const vectorRecords = await createVectorEmbeddings(hashedDocuments, documentUrl)
        // ===========================================================
        // STEP 6: Upload to Pinecone
        // ===========================================================
        await uploadVectors(pineconeClient, indexName, vectorRecords)

        // ===========================================================
        // STEP 7: Format and return response
        // ===========================================================
        const responseDocuments = formatResponse(hashedDocuments)

        return NextResponse.json({ success: true, documents: responseDocuments })

    } catch (error) {
        console.error('Error ingesting content:', error)
        return NextResponse.json(
            { success: false, error: 'Failed to ingest content' },
            { status: 500 }
        )
    }
}
