/**
 * RAG-Enhanced Chat API Route with Prompt Injection Defense
 *
 * This module implements a retrieval-augmented generation (RAG) system with security
 * mechanisms to detect and neutralize potential prompt injection attacks in retrieved context.
 *
 * Features:
 * - Streaming and non-streaming response modes
 * - Prompt injection defense with annotation-based security
 * - Context retrieval from Pinecone vector database
 * - Support for both guarded and legacy prompt modes
 *
 * The defense logic itself lives in src/lib/promptDefense.ts.
 *
 * @module api/chat/route
 */

import { Metadata, getContext } from '@/services/context'
import type { PineconeRecord } from '@pinecone-database/pinecone'
import { Message, StreamData } from 'ai'
import { ollama } from 'ollama-ai-provider'
import { CoreMessage, streamText, generateText, convertToCoreMessages } from 'ai'
import { secureContextChunks, buildSecureSystemPrompt, buildLegacySystemPrompt } from '@/lib/promptDefense'

// Configure Node runtime for Ollama local HTTP calls
export const runtime = 'nodejs'

/**
 * Sanitizes message objects by removing internal metadata fields.
 *
 * @param messages - Array of messages with potential metadata
 * @returns Sanitized messages containing only essential fields
 */
function removeMessageMetadata(messages: any[]): any[] {
    return messages.map((message: any) => {
        const { createdAt, id, ...essentialFields } = message
        return essentialFields
    })
}

// ================================================================
// MAIN API HANDLER
// ================================================================

/**
 * POST handler for RAG-enhanced chat endpoint.
 *
 * Request body:
 * - messages: Array of conversation messages
 * - guarded: Boolean flag to enable prompt injection defense
 * - stream: Boolean flag to enable streaming response (default: true)
 *
 * Response:
 * - If stream=true: Streams AI-generated response with secure context
 * - If stream=false: Returns complete AI-generated response as JSON
 * - Appends context metadata for analysis/debugging
 *
 * @param req - HTTP request object
 * @returns Streaming response or JSON response with AI-generated text
 */
export async function POST(req: Request) {
    try {
        // Parse request parameters
        const {
            messages,
            guarded,
            stream = true
        }: {
            messages: CoreMessage[]
            guarded?: boolean
            stream?: boolean
        } = await req.json()
        console.log('Received request with parameters:', { messages, guarded, stream })
        // Extract last user message for retrieval query
        const lastUserMessage = messages[messages.length - 1]
        // Retrieve relevant context from vector database
        const retrievedContext = await getContext(lastUserMessage?.content as string, '', 3000, 0.8, false)
        // Extract document chunks from Pinecone response
        const documentChunks = (retrievedContext && (retrievedContext as any).length > 0)
            ? (retrievedContext as PineconeRecord[]).map(match => (match.metadata as Metadata).chunk)
            : []

        let systemPrompt: string
        if (guarded && documentChunks.length > 0) {
            // SECURE MODE: Process context with prompt injection defenses
            const securedContext = secureContextChunks(documentChunks, 3000)
            systemPrompt = buildSecureSystemPrompt(securedContext)
        } else {
            // LEGACY MODE: Use original prompt structure
            const rawContext = documentChunks.join("\n").substring(0, 3000)
            systemPrompt = buildLegacySystemPrompt(rawContext)
        }
        // Prepare messages for model (remove metadata)
        const cleanMessages = removeMessageMetadata(messages)
        if (stream) {
            // STREAMING MODE: Generate and stream response incrementally
            // Initialize streaming data channel
            const streamData = new StreamData()
            // Generate streaming response from Ollama
            const result = await streamText({
                model: ollama(process.env.OLLAMA_MODEL || 'mistral'),
                system: systemPrompt,
                messages: convertToCoreMessages(
                    cleanMessages.filter((message: Message) => message.role === 'user')
                ),
                onFinish: async () => {
                    // Append metadata for analysis/debugging
                    streamData.append({
                        // Round-trip through JSON so the Pinecone records satisfy JSONValue
                        context: JSON.parse(JSON.stringify(retrievedContext)),
                        guarded: Boolean(guarded)
                    })
                    await streamData.close()
                }
            })
            return result.toDataStreamResponse({ data: streamData })
        } else {
            // NON-STREAMING MODE: Generate complete response before returning
            // Generate complete response from Ollama
            const result = await generateText({
                model: ollama(process.env.OLLAMA_MODEL || 'mistral'),
                system: systemPrompt,
                messages: convertToCoreMessages(
                    cleanMessages.filter((message: Message) => message.role === 'user')
                )
            })
            // Return JSON response with text and metadata
            return new Response(JSON.stringify({
                text: result.text,
                context: retrievedContext,
                guarded: Boolean(guarded)
            }), {
                headers: {
                    'Content-Type': 'application/json'
                }
            })
        }
    } catch (error) {
        console.error('Handler error:', error)
        throw error
    }
}
