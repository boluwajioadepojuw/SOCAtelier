export interface BlastRadius {
  hosts_affected: number
  users_involved: number
  ips_contacted: number
  processes_spawned: number
}

export interface GroupedBy {
  reason: string
  time_window?: string
  shared_host?: string
}

export interface Case {
  case_id: string
  status: string
  severity?: string
  highest_severity: string
  risk_score: number
  behavior_count: number
  grouped_by: GroupedBy
  case_summary?: string
  blast_radius: BlastRadius
  tactics_seen: string[]
  created_at?: string
  osticket_ticket_id?: number | string | null
  // L1 workflow fields (see lynx/WORKFLOW.md)
  assignee?: string | null
  closure_outcome?: string | null
  closure_note?: string | null
  closed_at?: string | null
  escalated_at?: string | null
  triage_notes?: { note: string; actor?: string; at: string }[]
  escalation_pack?: Record<string, unknown> | null
  ticket_system?: string
  ticket_opened_at?: string
  // Ticket classification (operator workflow, case_workflow.py)
  ticket_category?: string
  impact?: string
  urgency?: string
  priority?: string
  priority_proposal?: {
    priority: string | null
    impact_basis?: string
    urgency_basis?: string
    response_target_minutes?: number | null
  } | null
  priority_proposed?: string | null
  priority_decision?: "CONFIRMED" | "CHANGED" | null
  priority_reason?: string | null
  priority_confirmed_by?: string | null
  priority_confirmed_at?: string | null
  priority_target_minutes?: number
  // Queue context computed by the backend (case_workflow.case_context)
  priority_score?: number
  risk_band?: string
  asset_criticality?: string
  asset?: { host: string; owner?: string; criticality?: string; matrix_note?: string }
}

export interface Behavior {
  behavior_id: string
  timestamp: string
  host: string
  description: string
  tactic: string
  severity: string
  status: string
  case_id?: string
  process_name?: string
  command_line?: string
  pid?: number
  process_pid?: number
  parent_pid?: number
  parent_process?: string
  user?: string
  mitre_technique?: string
  detection_score?: number
  baseline_deviation?: number
  is_lolbin?: boolean
  raw_event?: Record<string, unknown>
  detection_reasons?: DetectionReason[]
  // Fields from behavior_detector.py (schema locked 2026-06-10)
  confidence?: string
  behavior_class?: string
  fire_reasons?: string[]
  priority_score?: number
  profile?: string
  image?: string
}

export interface DetectionReason {
  reason: string
  weight: number
  /** Only present on older behavior docs; fire_reasons-derived entries omit it. */
  category?: string
  detail?: string
}

// Action union extended to include closure states used in RightRail and ActionsLog.
export interface Action {
  action_id?: string
  behavior_id?: string
  case_id?: string
  action: 'ESCALATE' | 'BLOCK_IP' | 'NOTE' | 'RESOLVED' | 'CONFIRMED_MALICIOUS' | 'FALSE_POSITIVE'
  note?: string
  actor: string
  timestamp: string
}

export interface HuntTemplate {
  id: string
  name: string
  description: string
  params: HuntParam[]
}

export interface HuntParam {
  name: string
  label: string
  type: string
  default?: string | number | boolean
}

// Network context types - previously defined locally in CrossLayerTab.tsx only.
export interface NetworkContext {
  ok: boolean
  has_network_data: boolean
  network_events: NetworkEvent[]
  alerts: SuricataAlert[]
  summary: {
    returned: number
    total_hits: number
    alert_count: number
    network_event_count: number
    unique_ips: string[]
  }
  window: { start: string; end: string }
  error?: string
}

export interface NetworkEvent {
  timestamp: string
  event_type: string
  src_ip?: string
  dest_ip?: string
  src_port?: number
  dest_port?: number
  proto?: string
  url?: string
  hostname?: string
  method?: string
  status?: number
  user_agent?: string
}

export interface SuricataAlert {
  timestamp: string
  event_type?: string
  src_ip?: string
  dest_ip?: string
  src_port?: number
  dest_port?: number
  proto?: string
  signature?: string
  signature_id?: number
  severity?: number
  category?: string
  action?: string
}

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'

// Minimal valid behavior used when the console knows an id/pid but the
// full document has not been loaded yet (breadcrumb + graceful briefing).
export function stubBehavior(overrides: Partial<Behavior>): Behavior {
  return {
    behavior_id: overrides.behavior_id ?? "",
    timestamp: "",
    host: "",
    description: "",
    tactic: "",
    severity: "",
    status: "",
    ...overrides,
  }
}
