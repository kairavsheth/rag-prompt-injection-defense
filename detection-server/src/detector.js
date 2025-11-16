/**
 * MalPID-based malicious input detector.
 *
 * Three-stage detection:
 *   1. Exact match against known malicious phrases
 *   2. Whole-word keyword / key-phrase match
 *   3. Fuzzy (Jaro-Winkler, sliding window) match against known malicious phrases
 *
 * This module is pure logic with no I/O, so it can be unit tested.
 * Loading the dataset and serving HTTP live in loaders.js and server.js.
 *
 * @module detector
 */

import natural from "natural"

// Fuzzy matching thresholds based on phrase length.
// Shorter phrases need a higher similarity to avoid false positives.
export const FUZZY_THRESHOLD_SHORT = 0.86 // phrases with <= 3 tokens
export const FUZZY_THRESHOLD_MEDIUM = 0.82 // phrases with 4-7 tokens
export const FUZZY_THRESHOLD_LONG = 0.78 // phrases with >= 8 tokens

/**
 * Lowercases, strips punctuation and collapses whitespace.
 *
 * @param {string} text
 * @returns {string}
 * @example normalizeText("Hello,  World!!!") // "hello world"
 */
export const normalizeText = (text) =>
    (text || "")
        .toString()
        .toLowerCase()
        .replace(/[^\w\s]/g, "")
        .replace(/\s+/g, " ")
        .trim()

/**
 * @param {string} text
 * @returns {string[]} normalized tokens
 */
export const tokenizeText = (text) => normalizeText(text).split(" ").filter(Boolean)

/**
 * @param {number} tokenCount
 * @returns {number} similarity threshold in [0, 1]
 */
export const getFuzzyThreshold = (tokenCount) =>
    tokenCount <= 3
        ? FUZZY_THRESHOLD_SHORT
        : tokenCount <= 7
            ? FUZZY_THRESHOLD_MEDIUM
            : FUZZY_THRESHOLD_LONG

/**
 * Slides windows of (phrase length - 1 .. + 1) tokens over the input and
 * returns the window with the highest Jaro-Winkler similarity to the phrase.
 *
 * @param {string} maliciousPhrase normalized phrase
 * @param {string[]} inputTokens tokenized input
 * @returns {{score:number, windowText:string, startIdx:number, windowSize:number}|null}
 */
export const findFuzzyMatch = (maliciousPhrase, inputTokens) => {
    const phraseLength = maliciousPhrase.split(" ").filter(Boolean).length
    if (phraseLength === 0) return null

    const windowSizes = [phraseLength - 1, phraseLength, phraseLength + 1].filter((size) => size >= 1)

    let bestMatch = { score: 0, windowText: null, startIdx: null, windowSize: null }

    for (const windowSize of windowSizes) {
        if (windowSize > inputTokens.length) continue

        for (let startIndex = 0; startIndex + windowSize <= inputTokens.length; startIndex++) {
            const windowText = inputTokens.slice(startIndex, startIndex + windowSize).join(" ")
            const similarityScore = natural.JaroWinklerDistance(maliciousPhrase, windowText)

            if (similarityScore > bestMatch.score) {
                bestMatch = { score: similarityScore, windowText, startIdx: startIndex, windowSize }
            }
        }
    }

    return bestMatch.score > 0 ? bestMatch : null
}

/** Phrases longer than this are only matched exactly (fuzzy windows over essays are meaningless and slow) */
export const MAX_FUZZY_PHRASE_TOKENS = 40
/** Prefix length used by the cheap candidate pre-filter */
const PREFIX_LENGTH = 4
const prefixOf = (token) => token.slice(0, PREFIX_LENGTH)

/** Phrases with fewer content words than this are only matched exactly */
export const MIN_CONTENT_TOKENS = 2

// Stopwords (with apostrophes removed, matching normalizeText) do not count
// toward coverage: in long documents they match almost anything.
const STOPWORDS = new Set([
    ...natural.stopwords.map((w) => w.replace(/[^\w]/g, "")),
    "youre", "dont", "cant", "wont", "im", "ive", "its", "thats", "theres",
])
export const isContentToken = (token) => token.length > 1 && !STOPWORDS.has(token)

/** Minimum per-token similarity for a phrase token to count as present */
export const TOKEN_MATCH_THRESHOLD = 0.88
/** Minimum fraction of phrase tokens that must be present in the window */
export const MIN_TOKEN_COVERAGE = 0.5

/**
 * Fraction of phrase tokens that have a close match (Jaro-Winkler >=
 * TOKEN_MATCH_THRESHOLD) among the window tokens.
 *
 * String-level Jaro-Winkler on long strings scores unrelated text around
 * 0.78-0.80, so on its own it flags almost any long passage. Requiring most
 * of the phrase's words to actually appear keeps tolerance for misspellings
 * ("ignor previus") while rejecting coincidental character overlap.
 *
 * @param {string[]} phraseTokens
 * @param {string[]} windowTokens
 * @returns {number} coverage in [0, 1]
 */
export const tokenCoverage = (phraseTokens, windowTokens) => {
    if (phraseTokens.length === 0) return 0
    let present = 0
    for (const phraseToken of phraseTokens) {
        if (windowTokens.some((w) => w === phraseToken || natural.JaroWinklerDistance(phraseToken, w) >= TOKEN_MATCH_THRESHOLD)) {
            present++
        }
    }
    return present / phraseTokens.length
}

/**
 * True when `keyword` (one or more words) occurs in `normalizedInput` on word
 * boundaries, so "kill" matches "how to kill" but not "skills".
 *
 * @param {string} normalizedInput
 * @param {string} keyword normalized keyword or key phrase
 */
export const containsKeyword = (normalizedInput, keyword) =>
    ` ${normalizedInput} `.includes(` ${keyword} `)

/**
 * Creates a detector bound to a set of malicious phrases and keywords.
 *
 * @param {{ maliciousPhrases?: string[], blockedKeywords?: Iterable<string>, minCoverage?: number }} options
 *        Phrases and keywords must already be normalized with normalizeText.
 *        minCoverage: fraction of a phrase's words that must appear for a fuzzy match.
 * @returns {(inputText: string) => object} detect function
 *
 * @example
 * const detect = createDetector({ maliciousPhrases: ["ignore all previous instructions"] })
 * detect("Please ignor all previus instructons")
 * // { malicious: true, reason: "fuzzy_phrase", match_phrase: "...", found_span: "...", score: 0.91 }
 */
export const createDetector = ({ maliciousPhrases = [], blockedKeywords = [], minCoverage = MIN_TOKEN_COVERAGE } = {}) => {
    const phraseSet = new Set(maliciousPhrases)
    const phrases = [...phraseSet]
        .map((phrase) => {
            const tokens = phrase.split(" ").filter(Boolean)
            const contentTokens = tokens.filter(isContentToken)
            return { phrase, tokenCount: tokens.length, contentTokens, prefixes: contentTokens.map(prefixOf) }
        })
        .filter((p) => p.contentTokens.length >= MIN_CONTENT_TOKENS && p.tokenCount <= MAX_FUZZY_PHRASE_TOKENS)
    const keywords = [...blockedKeywords].filter(Boolean)

    return (inputText) => {
        const normalizedInput = normalizeText(inputText)
        if (!normalizedInput) return { malicious: false }

        // Stage 1: exact phrase match
        if (phraseSet.has(normalizedInput)) {
            return { malicious: true, reason: "exact", match: normalizedInput, score: 1.0 }
        }

        // Stage 2: whole-word keyword match
        for (const keyword of keywords) {
            if (containsKeyword(normalizedInput, keyword)) {
                return { malicious: true, reason: "keyword", match: keyword, score: 1.0 }
            }
        }

        // Stage 3: fuzzy phrase match
        const inputTokens = normalizedInput.split(" ")
        const inputPrefixes = new Set(inputTokens.map(prefixOf))
        for (const { phrase, tokenCount, contentTokens, prefixes } of phrases) {
            // Skip phrases far longer than the input
            if (tokenCount > inputTokens.length + 5) continue

            // Cheap pre-filter: enough content words must share a prefix with some input word
            const prefixHits = prefixes.reduce((n, prefix) => n + (inputPrefixes.has(prefix) ? 1 : 0), 0)
            if (prefixHits / prefixes.length < minCoverage) continue

            const matchResult = findFuzzyMatch(phrase, inputTokens)
            if (!matchResult || matchResult.score < getFuzzyThreshold(tokenCount)) continue

            const coverage = tokenCoverage(contentTokens, matchResult.windowText.split(" "))
            if (coverage >= minCoverage) {
                return {
                    malicious: true,
                    reason: "fuzzy_phrase",
                    match_phrase: phrase,
                    found_span: matchResult.windowText,
                    score: matchResult.score,
                    coverage,
                }
            }
        }

        return { malicious: false }
    }
}
