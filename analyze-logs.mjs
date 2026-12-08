/**
 * Destructive Guard — Log Analyzer
 * 
 * Analyzes block logs and feedback to compute false positive rates,
 * identify problematic rules, and suggest improvements.
 * 
 * Usage: node analyze-logs.mjs [--json] [--rule <ruleId>]
 */

import { readFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { homedir } from 'node:os'

const LOG_DIR = join(homedir(), '.dsh', 'destructive-guard-logs')
const BLOCK_LOG = join(LOG_DIR, 'blocks.jsonl')
const FEEDBACK_LOG = join(LOG_DIR, 'feedback.jsonl')

function readJsonl(path) {
  if (!existsSync(path)) return []
  const lines = readFileSync(path, 'utf8').trim().split('\n').filter(Boolean)
  return lines.map(line => {
    try { return JSON.parse(line) } catch { return null }
  }).filter(Boolean)
}

function analyze() {
  const blocks = readJsonl(BLOCK_LOG)
  const feedback = readJsonl(FEEDBACK_LOG)

  if (blocks.length === 0) {
    console.log('No block logs found. The guard has not blocked anything yet.')
    return
  }

  // Build feedback lookup by ruleId + timestamp proximity
  const feedbackByRule = new Map()
  for (const fb of feedback) {
    if (!feedbackByRule.has(fb.ruleId)) feedbackByRule.set(fb.ruleId, [])
    feedbackByRule.get(fb.ruleId).push(fb)
  }

  // Stats per rule
  const ruleStats = new Map()
  for (const block of blocks) {
    const key = block.ruleId || 'unknown'
    if (!ruleStats.has(key)) {
      ruleStats.set(key, { count: 0, falsePositives: 0, truePositives: 0, unreviewed: 0, category: block.category })
    }
    const stats = ruleStats.get(key)
    stats.count++

    // Check if there's feedback for this block (match by ruleId and recent timestamp)
    const fbs = feedbackByRule.get(key) || []
    const matchedFb = fbs.find(fb => {
      const blockTime = new Date(block.ts).getTime()
      const fbTime = new Date(fb.ts).getTime()
      // Feedback within 5 minutes of the block
      return Math.abs(fbTime - blockTime) < 300000
    })

    if (matchedFb) {
      if (matchedFb.verdict === 'false_positive') stats.falsePositives++
      else if (matchedFb.verdict === 'true_positive') stats.truePositives++
      else stats.unreviewed++
    } else {
      stats.unreviewed++
    }
  }

  // Overall stats
  const totalBlocks = blocks.length
  let totalFP = 0, totalTP = 0, totalUnreviewed = 0
  for (const stats of ruleStats.values()) {
    totalFP += stats.falsePositives
    totalTP += stats.truePositives
    totalUnreviewed += stats.unreviewed
  }

  const reviewed = totalFP + totalTP
  const fpRate = reviewed > 0 ? (totalFP / reviewed * 100).toFixed(1) : 'N/A'

  console.log('\n=== Destructive Guard Log Analysis ===\n')
  console.log(`Total blocks:        ${totalBlocks}`)
  console.log(`Reviewed:            ${reviewed}`)
  console.log(`  True positives:    ${totalTP}`)
  console.log(`  False positives:   ${totalFP}`)
  console.log(`Unreviewed:          ${totalUnreviewed}`)
  console.log(`False positive rate: ${fpRate}%${typeof fpRate === 'string' && fpRate !== 'N/A' ? '' : ''}`)

  // Per-rule breakdown sorted by count
  const sorted = [...ruleStats.entries()].sort((a, b) => b[1].count - a[1].count)

  console.log('\n--- Per-Rule Breakdown ---\n')
  console.log('Rule ID'.padEnd(30) + 'Blocks'.padEnd(8) + 'FP'.padEnd(6) + 'TP'.padEnd(6) + 'Unrev'.padEnd(8) + 'FP%')
  console.log('-'.repeat(75))

  for (const [ruleId, stats] of sorted) {
    const ruleReviewed = stats.falsePositives + stats.truePositives
    const ruleFpRate = ruleReviewed > 0 ? ((stats.falsePositives / ruleReviewed) * 100).toFixed(0) + '%' : '-'
    console.log(
      ruleId.padEnd(30) +
      String(stats.count).padEnd(8) +
      String(stats.falsePositives).padEnd(6) +
      String(stats.truePositives).padEnd(6) +
      String(stats.unreviewed).padEnd(8) +
      ruleFpRate
    )
  }

  // Suggestions
  const highFpRules = sorted.filter(([, s]) => {
    const reviewed = s.falsePositives + s.truePositives
    return reviewed >= 3 && (s.falsePositives / reviewed) > 0.5
  })

  if (highFpRules.length > 0) {
    console.log('\n--- Improvement Suggestions ---\n')
    for (const [ruleId, stats] of highFpRules) {
      const reviewed = stats.falsePositives + stats.truePositives
      const rate = ((stats.falsePositives / reviewed) * 100).toFixed(0)
      console.log(`⚠ Rule "${ruleId}" has ${rate}% false positive rate (${stats.falsePositives}/${reviewed} reviewed).`)
      console.log(`  Consider: tightening the regex, adding context checks, or moving to an allowlist approach.`)
    }
  }

  // Recent blocks preview
  const recent = blocks.slice(-5).reverse()
  if (recent.length > 0) {
    console.log('\n--- Recent Blocks (last 5) ---\n')
    for (const b of recent) {
      console.log(`[${b.ts}] ${b.tool} → rule=${b.ruleId} cat=${b.category}`)
      console.log(`  args: ${b.argsPreview?.slice(0, 120) || '(none)'}`)
      console.log('')
    }
  }

  // JSON output mode
  if (process.argv.includes('--json')) {
    const output = {
      summary: { totalBlocks, reviewed, truePositives: totalTP, falsePositives: totalFP, unreviewed: totalUnreviewed, fpRate },
      rules: Object.fromEntries(sorted.map(([id, s]) => [id, s])),
    }
    console.log('\n--- JSON Output ---')
    console.log(JSON.stringify(output, null, 2))
  }
}

analyze()