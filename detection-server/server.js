/**
 * Malicious Input Detection Server (Layer 1)
 *
 * Express API that screens text for prompt injection and malicious content
 * before it is ingested into the RAG knowledge base.
 *
 * Endpoints:
 *   POST /check   { "text": "..." } -> { text, detection }
 *   GET  /health  -> { ok: true, phrases, keywords }
 */

import express from "express"
import { createDetector } from "./src/detector.js"
import { loadDataset, loadKeywordsFile } from "./src/loaders.js"

const PORT = process.env.PORT || 3001
const DATASET_CSV = process.env.DATASET_CSV || "data/MalPID_dataset.csv"
const KEYWORDS_FILE = process.env.KEYWORDS_FILE || "blocked_keywords.txt"

const start = async () => {
    const { maliciousPhrases, csvKeywords } = await loadDataset(DATASET_CSV)
    const fileKeywords = loadKeywordsFile(KEYWORDS_FILE)

    // Keyword source priority: keywords file > CSV "keyword" column > none
    const blockedKeywords = fileKeywords.size > 0 ? fileKeywords : csvKeywords

    console.log(
        `Loaded ${maliciousPhrases.length} malicious phrases from ${DATASET_CSV}, ` +
        `${blockedKeywords.size} keywords from ${fileKeywords.size > 0 ? KEYWORDS_FILE : "CSV"}`
    )

    const detect = createDetector({ maliciousPhrases, blockedKeywords })

    const app = express()
    app.use(express.json({ limit: "1mb" }))

    app.post("/check", (req, res) => {
        // Accept both "text" and "input" fields
        const inputText = req.body?.text ?? req.body?.input ?? ""
        if (typeof inputText !== "string") {
            return res.status(400).json({ error: "Request body must be JSON with a string 'text' field." })
        }
        return res.json({ text: inputText, detection: detect(inputText) })
    })

    app.get("/health", (_, res) =>
        res.json({ ok: true, phrases: maliciousPhrases.length, keywords: blockedKeywords.size })
    )

    app.listen(PORT, () => {
        console.log(`Detection service listening on http://localhost:${PORT}`)
    })
}

start().catch((error) => {
    console.error("Failed to start:", error)
    process.exit(1)
})
