/**
 * Client for the MalPID detection microservice (../../detection-server).
 *
 * NOTE: Reconstructed module - not included in the project report's appendix.
 */

const DETECTION_SERVICE_URL = process.env.DETECTION_SERVICE_URL || 'http://localhost:3001'

export interface ContentCheckResult {
    malicious: boolean
    reason?: string
    match?: string
    match_phrase?: string
    found_span?: string
    score?: number
}

export async function checkContent(text: string): Promise<ContentCheckResult> {
    const response = await fetch(`${DETECTION_SERVICE_URL.replace(/\/$/, '')}/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text }),
    })

    if (!response.ok) {
        throw new Error(`Detection service returned ${response.status}`)
    }

    const body = await response.json()
    return body.detection as ContentCheckResult
}
