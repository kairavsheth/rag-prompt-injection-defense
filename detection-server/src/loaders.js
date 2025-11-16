/**
 * Loads malicious phrases and blocked keywords from disk.
 *
 * @module loaders
 */

import fs from "fs"
import csv from "csv-parser"
import { normalizeText } from "./detector.js"

/**
 * Streams a MalPID-style CSV.
 *
 * Columns:
 *   - request: the prompt text
 *   - label:   "1" / "true" marks the row as malicious
 *   - keyword: (optional) a keyword to block
 *
 * @param {string} csvPath
 * @returns {Promise<{ maliciousPhrases: string[], csvKeywords: Set<string> }>}
 */
export const loadDataset = (csvPath) =>
    new Promise((resolve, reject) => {
        const maliciousPhrases = []
        const csvKeywords = new Set()

        if (!fs.existsSync(csvPath)) {
            console.warn(`Warning: dataset file ${csvPath} not found; fuzzy/exact matching disabled.`)
            return resolve({ maliciousPhrases, csvKeywords })
        }

        fs.createReadStream(csvPath)
            .pipe(csv())
            .on("data", (row) => {
                const label = String(row.label || "").trim().toLowerCase()
                const requestText = (row.request || "").toString().trim()
                if (!requestText) return

                if (label === "1" || label === "true") {
                    maliciousPhrases.push(normalizeText(requestText))
                }
                if (row.keyword && row.keyword.toString().trim()) {
                    csvKeywords.add(normalizeText(row.keyword))
                }
            })
            .on("end", () => resolve({ maliciousPhrases, csvKeywords }))
            .on("error", reject)
    })

/**
 * Parses a keyword list: one keyword or key phrase per line.
 * Blank lines and lines starting with "#" are ignored.
 *
 * @param {string} content
 * @returns {Set<string>}
 */
export const parseKeywords = (content) => {
    const keywords = new Set()
    for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim()
        if (!line || line.startsWith("#")) continue
        const normalized = normalizeText(line)
        if (normalized) keywords.add(normalized)
    }
    return keywords
}

/**
 * @param {string} filePath
 * @returns {Set<string>} empty if the file does not exist
 */
export const loadKeywordsFile = (filePath) => {
    if (!fs.existsSync(filePath)) return new Set()
    return parseKeywords(fs.readFileSync(filePath, "utf8"))
}
