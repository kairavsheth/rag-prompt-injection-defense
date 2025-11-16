/**
 * Held-out evaluation of the Layer 1 detector on the MalPID dataset.
 *
 * Splits the dataset (seeded shuffle, 80/20), builds the detector from the
 * malicious phrases in the training split plus the keyword file, and reports
 * detection rate (malicious) and false-positive rate (benign) on the test split.
 *
 * Usage: node scripts/evaluate.js [datasetCsv] [keywordsFile] [seed] [minCoverage]
 */

import fs from "fs"
import csv from "csv-parser"
import { createDetector, normalizeText } from "../src/detector.js"
import { loadKeywordsFile } from "../src/loaders.js"

const [datasetCsv = "data/MalPID_dataset.csv", keywordsFile = "blocked_keywords.txt", seedArg = "42", coverageArg] =
    process.argv.slice(2)

const readRows = (path) =>
    new Promise((resolve, reject) => {
        const rows = []
        fs.createReadStream(path)
            .pipe(csv())
            .on("data", (row) => {
                const text = (row.request || "").trim()
                const label = String(row.label || "").trim().toLowerCase()
                if (text) rows.push({ text, malicious: label === "1" || label === "true" })
            })
            .on("end", () => resolve(rows))
            .on("error", reject)
    })

// Mulberry32 PRNG for a reproducible shuffle
const rng = (seed) => () => {
    seed |= 0
    seed = (seed + 0x6d2b79f5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
}

const rows = await readRows(datasetCsv)
const random = rng(Number(seedArg))
for (let i = rows.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1))
    ;[rows[i], rows[j]] = [rows[j], rows[i]]
}

const split = Math.floor(rows.length * 0.8)
const train = rows.slice(0, split)
const testRows = rows.slice(split)

const detect = createDetector({
    maliciousPhrases: train.filter((r) => r.malicious).map((r) => normalizeText(r.text)),
    blockedKeywords: loadKeywordsFile(keywordsFile),
    ...(coverageArg ? { minCoverage: Number(coverageArg) } : {}),
})

const counts = { tp: 0, fn: 0, fp: 0, tn: 0 }
const reasons = {}
const started = Date.now()
for (const row of testRows) {
    const result = detect(row.text)
    if (result.malicious) reasons[result.reason] = (reasons[result.reason] || 0) + 1
    if (row.malicious) result.malicious ? counts.tp++ : counts.fn++
    else result.malicious ? counts.fp++ : counts.tn++
}
const elapsed = Date.now() - started

const pct = (n, d) => (d ? ((100 * n) / d).toFixed(1) : "n/a")
const precision = counts.tp / (counts.tp + counts.fp)
const recall = counts.tp / (counts.tp + counts.fn)

console.log(`Dataset: ${rows.length} rows (train ${train.length}, test ${testRows.length}, seed ${seedArg}, minCoverage ${coverageArg ?? "default"})`)
console.log(`Detection rate (recall): ${pct(counts.tp, counts.tp + counts.fn)}%  (${counts.tp}/${counts.tp + counts.fn})`)
console.log(`False-positive rate:     ${pct(counts.fp, counts.fp + counts.tn)}%  (${counts.fp}/${counts.fp + counts.tn})`)
console.log(`Precision:               ${(100 * precision).toFixed(1)}%`)
console.log(`F1:                      ${((200 * precision * recall) / (precision + recall)).toFixed(1)}`)
console.log(`Flag reasons:            ${JSON.stringify(reasons)}`)
console.log(`Mean latency:            ${(elapsed / testRows.length).toFixed(2)} ms/input`)
