import type { JurisdictionProfile, RuleMetadata } from '../contracts.js'
import type { RawRepoFinding, RepoFileEntry } from './types.js'

function buildSupabaseMissingRlsRule(jurisdiction: JurisdictionProfile): RuleMetadata {
  return {
    id: 'repo-supabase-rls-missing',
    version: '1.0.0',
    sourceCitation: 'Supabase Database Linter 0007 / 0013 / 0024; CVE-2025-48757',
    sourceEffectiveDate: '2025-05-01',
    jurisdiction,
    exclusions: [
      'Inspects static SQL migrations under supabase/migrations/*.sql only.',
      'Does not connect to a live database instance to inspect runtime catalog state.',
    ],
    evidenceBoundary:
      'Observed CREATE TABLE statement in supabase/migrations/*.sql without a matching ENABLE ROW LEVEL SECURITY statement across scanned migrations.',
  }
}

function buildSupabasePermissiveRule(jurisdiction: JurisdictionProfile): RuleMetadata {
  return {
    id: 'repo-supabase-rls-permissive-policy',
    version: '1.0.0',
    sourceCitation: 'Supabase Database Linter 0024 (Permissive RLS Policy)',
    sourceEffectiveDate: '2025-05-01',
    jurisdiction,
    exclusions: [
      'Flags permissive USING (true) or WITH CHECK (true) expressions unless scoped exclusively TO service_role.',
    ],
    evidenceBoundary:
      'Observed CREATE POLICY statement in supabase/migrations/*.sql with an unrestricted true predicate.',
  }
}

function buildFirebaseRulesMetadata(jurisdiction: JurisdictionProfile): RuleMetadata {
  return {
    id: 'repo-firebase-open-rules',
    version: '1.0.0',
    sourceCitation: 'Firebase Cloud Firestore Security Rules Reference',
    sourceEffectiveDate: '2025-01-01',
    jurisdiction,
    exclusions: [
      'Inspects static firestore.rules syntax only; does not evaluate Firebase project IAM or App Check.',
    ],
    evidenceBoundary:
      'Observed open expiry-less or unauthenticated allow rule in firestore.rules.',
  }
}

function stripSqlComments(sql: string): string {
  return sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\r\n]*/g, ' ')
}

function normalizeTableIdentifier(rawSchema: string | undefined, rawTable: string): string {
  const clean = (value: string): string => value.replaceAll('"', '').trim().toLowerCase()
  const schema = rawSchema ? clean(rawSchema) : 'public'
  return `${schema}.${clean(rawTable)}`
}

interface TableDefinition {
  tableKey: string
  filePath: string
  snippet: string
}

function extractCreatedTables(files: readonly RepoFileEntry[]): TableDefinition[] {
  const tables: TableDefinition[] = []
  const createRe =
    /\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:"?([a-zA-Z_][\w$]*)"?)\s*\.\s*)?"?([a-zA-Z_][\w$]*)"?/gi

  for (const file of files) {
    const cleaned = stripSqlComments(file.content)
    createRe.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = createRe.exec(cleaned)) !== null) {
      const schema = match[1]
      const table = match[2] ?? ''
      if (schema && schema.toLowerCase() !== 'public') continue
      const tableKey = normalizeTableIdentifier(schema, table)
      tables.push({
        tableKey,
        filePath: file.path,
        snippet: match[0].replace(/\s+/g, ' ').trim(),
      })
    }
  }
  return tables
}

function extractRlsEnabledTables(files: readonly RepoFileEntry[]): Set<string> {
  const enabled = new Set<string>()
  const rlsRe =
    /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:(?:"?([a-zA-Z_][\w$]*)"?)\s*\.\s*)?"?([a-zA-Z_][\w$]*)"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi

  for (const file of files) {
    const cleaned = stripSqlComments(file.content)
    rlsRe.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = rlsRe.exec(cleaned)) !== null) {
      enabled.add(normalizeTableIdentifier(match[1], match[2] ?? ''))
    }
  }
  return enabled
}

function findPermissivePolicies(
  files: readonly RepoFileEntry[],
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const findings: RawRepoFinding[] = []
  const rule = buildSupabasePermissiveRule(jurisdiction)
  const policyRe = /\bCREATE\s+POLICY\b[\s\S]*?;/gi

  for (const file of files) {
    const cleaned = stripSqlComments(file.content)
    policyRe.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = policyRe.exec(cleaned)) !== null) {
      const stmt = match[0].replace(/\s+/g, ' ').trim()
      if (/\bTO\s+service_role\b/i.test(stmt) && !/\bTO\s+(?:public|anon|authenticated)\b/i.test(stmt)) {
        continue
      }
      if (!/\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(stmt)) continue
      findings.push({
        rule,
        classification: 'observed_fact',
        severity: 'high',
        title: 'Permissive Supabase RLS policy uses unconditional true expression',
        summary:
          'A CREATE POLICY statement allows unrestricted access via USING (true) or WITH CHECK (true) for public/authenticated roles.',
        rawSnippet: stmt.slice(0, 240),
        location: file.path,
        confidenceLevel: 'high_deterministic_ast',
        regressionRiskTier: 'medium_assisted',
      })
    }
  }
  return findings
}

export function checkSupabaseRlsMigrations(
  files: readonly RepoFileEntry[],
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const migrationFiles = files.filter((f) => /(?:^|\/)supabase\/migrations\/.+\.sql$/i.test(f.path))
  if (migrationFiles.length === 0) return []

  const createdTables = extractCreatedTables(migrationFiles)
  const rlsEnabled = extractRlsEnabledTables(migrationFiles)
  const missingRule = buildSupabaseMissingRlsRule(jurisdiction)
  const seenTables = new Set<string>()
  const findings: RawRepoFinding[] = []

  for (const def of createdTables) {
    if (rlsEnabled.has(def.tableKey) || seenTables.has(def.tableKey)) continue
    seenTables.add(def.tableKey)
    findings.push({
      rule: missingRule,
      classification: 'observed_fact',
      severity: 'critical',
      title: `Supabase table ${def.tableKey} created without ENABLE ROW LEVEL SECURITY`,
      summary:
        `Migration ${def.filePath} creates ${def.tableKey} without a matching ALTER TABLE ... ENABLE ROW LEVEL SECURITY statement, exposing PostgREST table access when anon/authenticated keys are active.`,
      rawSnippet: def.snippet,
      location: `${def.filePath}#${def.tableKey}`,
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
    })
  }

  findings.push(...findPermissivePolicies(migrationFiles, jurisdiction))
  return findings
}

export function checkFirebaseFirestoreRules(
  files: readonly RepoFileEntry[],
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const ruleFiles = files.filter((f) => /(?:^|\/)firestore\.rules$/i.test(f.path))
  if (ruleFiles.length === 0) return []

  const rule = buildFirebaseRulesMetadata(jurisdiction)
  const findings: RawRepoFinding[] = []
  const openRuleRe =
    /\ballow\s+[^;:\r\n]+:\s*if\s+(?:true|request\.auth\s*==\s*null)\s*;?/gi

  for (const file of ruleFiles) {
    const cleaned = file.content.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\r\n]*/g, ' ')
    openRuleRe.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = openRuleRe.exec(cleaned)) !== null) {
      const snippet = match[0].replace(/\s+/g, ' ').trim()
      findings.push({
        rule,
        classification: 'observed_fact',
        severity: 'critical',
        title: 'Firestore security rules grant open unauthenticated access',
        summary:
          `Rules in ${file.path} include "${snippet}", permitting unauthenticated public reads or writes without an expiry or request.auth check.`,
        rawSnippet: snippet,
        location: file.path,
        confidenceLevel: 'high_deterministic_ast',
        regressionRiskTier: 'low_deterministic',
      })
    }
  }
  return findings
}
