import type { Case, Behavior, Action, HuntTemplate } from './types'

const BASE = '/api'

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`)
  const data = await res.json()
  if (!data.ok) throw new Error(data.error || data.detail || 'API error')
  return data as T
}

async function patch<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const data = await res.json()
  if (!data.ok) throw new Error(data.error || data.detail || 'API error')
  return data as T
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const data = await res.json()
  if (!data.ok) throw new Error(data.error || data.detail || 'API error')
  return data as T
}

// ── Cases ──────────────────────────────────────────────────────────────────
export const fetchCases = () =>
  get<{ ok: true; cases: Case[] }>('/cases').then(d => d.cases)

export const fetchCaseBehaviors = (caseId: string) =>
  get<{ ok: true; behaviors: Behavior[] }>(`/cases/${caseId}/behaviors`).then(d => d.behaviors)

export const fetchCaseSummary = (caseId: string) =>
  get<{ ok: true; summary: string }>(`/cases/${caseId}/summary`).then(d => d.summary)

// ── Behaviors ──────────────────────────────────────────────────────────────
export const fetchProcessTree = (behaviorId: string, ts?: string) =>
  get<{ ok: true; nodes: unknown[]; edges: unknown[]; behavior_pid: number }>(
    `/behaviors/${behaviorId}/process_tree${ts ? `?ts=${encodeURIComponent(ts)}` : ""}`
  )

export interface Briefing {
  summary: string
  next_steps: string[]
  escalate: boolean
}

export const fetchBriefing = (behaviorId: string) =>
  get<{ ok: true; briefing?: Briefing; summary?: string; next_steps?: string[]; escalate?: boolean }>(
    `/brief/${behaviorId}`
  )

// Centralised network context fetch — single source of truth.
// Throws on non-ok response so callers can handle errors consistently.
export async function fetchNetworkContext(behaviorId: string) {
  const res = await fetch(`${BASE}/behaviors/${behaviorId}/network_context`)
  if (!res.ok) throw new Error(`network_context fetch failed: ${res.status}`)
  return res.json()
}

export async function fetchSimilarCases(behaviorId: string) {
  const res = await fetch(`${BASE}/behaviors/${behaviorId}/similar_cases`)
  if (!res.ok) throw new Error(`similar_cases fetch failed: ${res.status}`)
  return res.json()
}

// ── Analyst actions (append-only audit trail) ───────────────────────────────
export const fetchActions = () =>
  get<{ ok: true; actions: Action[]; total: number }>('/actions')

export const postAction = (payload: {
  action: string
  case_id?: string | null
  behavior_id?: string | null
  actor?: string
  note?: string | null
}) => post<{ ok: true }>('/actions', { actor: 'analyst', ...payload })

// ── Hunt ───────────────────────────────────────────────────────────────────
export interface HuntRunResult {
  columns: { name: string; type: string }[]
  rows: (string | number | boolean | null)[][]
  query: string
  total: number
}

export const fetchHuntTemplates = () =>
  get<{ ok: true; templates: HuntTemplate[] }>('/hunt/templates').then(d => d.templates)

export const runHunt = (templateId: string, params: Record<string, unknown>) =>
  post<{ ok: true } & HuntRunResult>('/hunt', { template_id: templateId, params })

export interface CopilotBrief {
  summary: string
  findings: string[]
  recommended_actions: string[]
  mitre_tags: string[]
  limitations?: string[]
}

// Payload matches POST /api/hunt/copilot exactly (template metadata + preview rows).
export const fetchCopilot = (payload: {
  template_id: string
  template_name: string
  template_description: string
  query: string
  columns: string[]
  total_rows: number
  preview_rows: (string | number | boolean | null)[][]
  suspicious_row_count?: number
}) => post<{ ok: true; copilot: CopilotBrief }>('/hunt/copilot', payload).then(d => d.copilot)

// ── L1 case workflow (assign / note / status / escalate / ticket) ───────────
export interface Asset {
  host: string
  owner?: string
  criticality: string
  business_hours?: string
  matrix_note?: string
}

export const fetchAssets = () =>
  get<{ ok: true; assets: Asset[] }>('/assets').then(d => d.assets)

export const assignCase = (caseId: string, assignee = 'analyst') =>
  post<{ ok: true; assignee: string }>(`/cases/${caseId}/assign`, { assignee })

export const addCaseNote = (caseId: string, note: string) =>
  post<{ ok: true }>(`/cases/${caseId}/notes`, { note })

export const updateCaseStatus = (
  caseId: string,
  payload: { status: string; outcome?: string; note?: string },
) => patch<{ ok: true; status: string; outcome?: string | null }>(`/cases/${caseId}/status`, payload)

export const escalateCase = (
  caseId: string,
  payload: { summary: string; findings: string[]; ruled_out: string[]; evidence: string[] },
) => post<{ ok: true; escalation_pack: unknown }>(`/cases/${caseId}/escalate`, payload)

export const createTicket = (caseId: string) =>
  post<{ ok: true; ticket_id: string | number; already?: boolean }>(`/cases/${caseId}/ticket`, {})
