import type { Case, Behavior, Action, HuntTemplate } from './types'

const BASE = '/api'

async function apiError(res: Response, data: { ok?: boolean; error?: string; detail?: string; problems?: string[] }): Promise<Error> {
  const parts = [data.error || data.detail || ("HTTP " + res.status)]
  if (Array.isArray(data.problems) && data.problems.length) parts.push("Missing: " + data.problems.join(", "))
  return new Error(parts.join(". "))
}


async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`)
  const data = await res.json()
  if (!data.ok) throw await apiError(res, data)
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

// Centralised network context fetch - single source of truth.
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

export const addCaseNote = (caseId: string, note: string, actor?: string) =>
  post<{ ok: true }>(`/cases/${caseId}/notes`, actor ? { note, actor } : { note })

export const updateCaseStatus = (
  caseId: string,
  payload: { status: string; outcome?: string; note?: string; actor?: string },
) => patch<{ ok: true; status: string; outcome?: string | null }>(`/cases/${caseId}/status`, payload)

export const escalateCase = (
  caseId: string,
  payload: { summary: string; findings: string[]; ruled_out: string[]; evidence: string[]; actor?: string },
) => post<{ ok: true; escalation_pack: unknown }>(`/cases/${caseId}/escalate`, payload)

export const createTicket = (caseId: string) =>
  post<{ ok: true; ticket_id: string | number; already?: boolean; system?: string; local?: boolean; note?: string | null }>(
    `/cases/${caseId}/ticket`, {})

// ── Procedures (playbooks) ─────────────────────────────────────────────────
export interface PlaybookMeta { id: string; title: string; available: boolean }

export const fetchPlaybooks = () =>
  get<{ ok: true; playbooks: PlaybookMeta[] }>('/playbooks').then(d => d.playbooks)

export const fetchCasePlaybook = (caseId: string) =>
  get<{ ok: true; id: string; title: string; profile?: string; markdown: string }>(
    `/cases/${caseId}/playbook`)

// ── Ticket classification ──────────────────────────────────────────────────
export interface Classification { category: string; impact: string; urgency: string }
export interface PriorityInfo { priority: string; score: number; response_target_minutes: number }

export const classifyCase = (caseId: string, c: Classification, actor?: string, reason?: string) =>
  post<{
    ok: true
    classification: Classification
    priority: PriorityInfo
    priority_decision?: string
    priority_proposed?: { priority: string | null; response_target_minutes?: number | null }
    priority_reason?: string | null
  }>(`/cases/${caseId}/classify`, { ...c, actor, reason })

// ── NOC availability ───────────────────────────────────────────────────────
export interface NocCheck { check: string; ok: boolean; latency_ms: number | null }
export interface NocHost {
  host: string
  criticality?: string
  status: 'UP' | 'DEGRADED' | 'DOWN'
  latency_ms?: number | null
  checks: NocCheck[]
  checks_passed: number
  checks_total: number
}
export interface NocStatus {
  ok: boolean
  hosts: NocHost[]
  checked_at?: string | null
  note?: string | null
  checks?: number
}

export const fetchNocStatus = () => get<NocStatus>('/noc/status')
export const runNocCheck = () =>
  post<NocStatus & { written?: number | null; write_error?: string | null }>('/noc/check', {})

// ── Shift handover ─────────────────────────────────────────────────────────
export interface ShiftOpenCase {
  case_id: string
  status: string
  assignee?: string | null
  priority?: string
  priority_score?: number
  criticality?: string
}
export interface ShiftSnapshot {
  open_cases: ShiftOpenCase[]
  open_count: number
  escalated_count: number
  closed_count: number
}
export interface Handover {
  shift_id: string
  segment: string
  analyst: string
  note: string
  saved_at?: string
  snapshot: ShiftSnapshot
}
export interface ShiftPreview {
  ok: boolean
  segment: string
  shift_id: string
  segments: string[]
  snapshot: ShiftSnapshot
  last_handover: Handover | null
}

export const fetchShift = (segment = '') =>
  get<ShiftPreview>(`/shift${segment ? `?segment=${encodeURIComponent(segment)}` : ''}`)

export const saveHandover = (payload: { analyst: string; note: string; segment: string }) =>
  post<{ ok: true; handover: Handover }>('/shift/handover', payload)

// ── Case diagnostics (why a tab is empty) ──────────────────────────────────
export interface CaseDiagnostics {
  ok: boolean
  case_id: string
  data_origin: 'live' | 'replay' | 'unknown' | string
  host?: string | null
  behaviours: { count: number; first_ts?: string | null; last_ts?: string | null }
  raw_telemetry: { available: boolean; docs: number; error?: string | null }
  network: { available: boolean; docs: number; error?: string | null }
  notes: string[]
}

export const fetchCaseDiagnostics = (caseId: string) =>
  get<CaseDiagnostics>(`/cases/${caseId}/diagnostics`)

// ── Raw telemetry documents for a case ─────────────────────────────────────
export interface RawEvent {
  id: string
  timestamp?: string
  event_code: string
  image?: string
  command_line?: string
  parent_image?: string
  pid?: string | number | null
  ppid?: string | number | null
  target?: string
  evidence_file?: string
  synthetic_pid?: boolean
  data_origin?: string
}

export const fetchCaseRawEvents = (caseId: string) =>
  get<{ ok: boolean; events: RawEvent[]; count: number; window?: { start?: string; end?: string }; note?: string | null }>(
    `/cases/${caseId}/raw_events`)
