import { useState } from "react"
import { useQueryClient } from "@tanstack/react-query"
import { useLynx } from "../LynxContext"
import { addCaseNote, assignCase, classifyCase, createTicket, escalateCase, fetchCasePlaybook, updateCaseStatus } from "../api"
import type { Case } from "../types"
import { getAnalyst } from "../analyst"

// The L1 decision loop: assign -> triage note -> escalate with a handoff pack,
// or close with an outcome and a written reason. See lynx/WORKFLOW.md.

const CATEGORIES: { value: string; label: string }[] = [
  { value: "PHISHING", label: "Phishing / email" },
  { value: "MALWARE", label: "Malware / endpoint" },
  { value: "PERSISTENCE", label: "Persistence" },
  { value: "CREDENTIAL_ACCESS", label: "Credential access" },
  { value: "LATERAL_MOVEMENT", label: "Lateral movement" },
  { value: "RECON", label: "Scan / reconnaissance" },
  { value: "IDENTITY", label: "Identity / logon" },
  { value: "AVAILABILITY", label: "Availability / service" },
  { value: "POLICY", label: "Policy / user request" },
  { value: "OTHER", label: "Other" },
]

const LEVELS: { value: string; label: string }[] = [
  { value: "LOW", label: "Low" },
  { value: "MEDIUM", label: "Medium" },
  { value: "HIGH", label: "High" },
]

const CLOSURE_OUTCOMES: { value: string; label: string }[] = [
  { value: "FALSE_POSITIVE", label: "False positive - rule fired on legitimate activity" },
  { value: "BENIGN_ACTIVITY", label: "Benign - real but authorized/expected activity" },
  { value: "TRUE_POSITIVE", label: "True positive - confirmed malicious" },
  { value: "DUPLICATE", label: "Duplicate - same root cause as another case" },
  { value: "INSUFFICIENT_EVIDENCE", label: "Insufficient evidence - documented and closed" },
]

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

const label: React.CSSProperties = {
  fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal",
  color: "var(--t3)", textTransform: "none", marginBottom: 4,
}

const input: React.CSSProperties = {
  width: "100%", background: "var(--bg3)", border: "1px solid var(--ln2)",
  borderRadius: 3, color: "var(--t1)", fontSize: 10, padding: "5px 8px",
  fontFamily: "var(--mono)", outline: "none", marginBottom: 6,
  boxSizing: "border-box",
}

const section: React.CSSProperties = {
  fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal",
  color: "var(--t3)", textTransform: "none", margin: "10px 0 6px",
}

function lines(text: string): string[] {
  return text.split("\n").map(s => s.trim()).filter(Boolean)
}

export default function WorkflowPanel({ selectedCase }: { selectedCase: Case }) {
  const qc = useQueryClient()
  const { setSelectedCase } = useLynx()

  function patchCase(patch: Partial<Case>) {
    // keep the panel in sync with what the backend just stored
    setSelectedCase({ ...selectedCase, ...patch })
  }
  const [open, setOpen] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [note, setNote] = useState("")
  const [summary, setSummary] = useState("")
  const [findings, setFindings] = useState("")
  const [ruledOut, setRuledOut] = useState("")
  const [evidence, setEvidence] = useState("")
  const [outcome, setOutcome] = useState("FALSE_POSITIVE")
  const [closeNote, setCloseNote] = useState("")
  const [category, setCategory] = useState("OTHER")
  const [impact, setImpact] = useState("MEDIUM")
  const [urgency, setUrgency] = useState("MEDIUM")
  const [priorityReason, setPriorityReason] = useState("")
  const [procedure, setProcedure] = useState<{ title: string; markdown: string } | null>(null)

  async function run(fn: () => Promise<void>) {
    setBusy(true)
    setMessage(null)
    try {
      await fn()
      await qc.invalidateQueries({ queryKey: ["cases"] })
    } catch (e) {
      setMessage("Error: " + errorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const status = (selectedCase.status || "OPEN").toUpperCase()
  const closed = status === "CLOSED"
  const ticket = selectedCase.osticket_ticket_id
  const proposal = selectedCase.priority_proposal

  async function acceptProposal() {
    if (!proposal?.priority) return
    setBusy(true)
    setMessage(null)
    try {
      const res = await classifyCase(
        selectedCase.case_id,
        {
          category,
          impact: (proposal.impact_basis || "MEDIUM") as "LOW" | "MEDIUM" | "HIGH",
          urgency: (proposal.urgency_basis || "MEDIUM") as "LOW" | "MEDIUM" | "HIGH",
        },
        getAnalyst(),
        "",
      )
      if (!res.ok) {
        setMessage((res as unknown as { error?: string }).error || "Classification rejected")
        return
      }
      patchCase({
        ticket_category: res.classification.category,
        impact: res.classification.impact,
        urgency: res.classification.urgency,
        priority: res.priority.priority,
        priority_proposed: res.priority_proposed?.priority ?? null,
        priority_decision: (res.priority_decision as "CONFIRMED" | "CHANGED") ?? null,
        priority_reason: res.priority_reason ?? null,
        priority_target_minutes: res.priority.response_target_minutes,
      })
      setMessage(
        `Priority ${res.priority.priority} accepted from proposal ` +
        `(${proposal.impact_basis} x ${proposal.urgency_basis}). Ticket SLA follows the P${res.priority.priority.slice(1)} topic.`
      )
    } catch (e) {
      setMessage("Error: " + errorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const btn = (text: string, key: string) => (
    <button
      onClick={() => setOpen(open === key ? null : key)}
      disabled={closed}
      style={{
        display: "flex", alignItems: "center", justifyContent: "space-between",
        width: "100%", marginBottom: 3, padding: "7px 8px", borderRadius: 3,
        cursor: closed ? "not-allowed" : "pointer", opacity: closed ? 0.45 : 1,
        border: "1px solid var(--ln2)", background: open === key ? "var(--bg3)" : "transparent",
        color: "var(--t2)", fontSize: 10, textAlign: "left", fontFamily: "inherit",
      }}
    >
      <span>{text}</span>
      <span style={{ fontSize: 11, color: "var(--t4)" }}>{open === key ? "▲" : "▼"}</span>
    </button>
  )

  return (
    <div>
      <div style={{ ...label, marginBottom: 6 }}>Case workflow</div>
      <div style={{
        padding: "6px 8px", background: "var(--bg3)", borderRadius: 3, marginBottom: 8,
        fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)", lineHeight: 1.7,
      }}>
        <div>status <strong style={{ color: "var(--t1)" }}>{status}</strong>
          {selectedCase.assignee ? <> | owner <strong style={{ color: "var(--t1)" }}>{selectedCase.assignee}</strong></> : " | unassigned"}
        </div>
        <div>
          asset <strong style={{ color: "var(--t1)" }}>{selectedCase.asset?.host || "unknown"}</strong>
          {selectedCase.asset_criticality ? <> ({selectedCase.asset_criticality})</> : null}
          {typeof selectedCase.priority_score === "number" ? <> | priority {selectedCase.priority_score}</> : null}
        </div>
        {selectedCase.priority
          ? <div>class <strong style={{ color: "var(--t1)" }}>{selectedCase.priority}</strong>
              {selectedCase.ticket_category ? <> | {selectedCase.ticket_category.toLowerCase()}</> : null}
              {selectedCase.priority_target_minutes ? <> | target {selectedCase.priority_target_minutes}m</> : null}
            </div>
          : <div>not classified yet</div>}
        {ticket ? <div>ticket <strong style={{ color: "var(--t1)" }}>#{String(ticket)}</strong></div> : <div>no ticket yet (manual)</div>}
      </div>

      <button
        onClick={() => run(async () => {
          const r = await assignCase(selectedCase.case_id, getAnalyst())
          patchCase({ assignee: r.assignee })
          setMessage("Case assigned to " + r.assignee)
        })}
        disabled={busy || closed}
        style={{ ...input, marginBottom: 4, cursor: closed ? "not-allowed" : "pointer", opacity: closed ? 0.45 : 1, textAlign: "left" }}
      >Take case ({selectedCase.assignee ? "reassign to me" : "assign to me"})</button>

      {btn("Add triage note", "note")}
      {open === "note" && (
        <div style={{ padding: "6px 8px", border: "1px solid var(--ln2)", borderRadius: 3, marginBottom: 6 }}>
          <textarea
            value={note} onChange={e => setNote(e.target.value)} rows={3}
            placeholder="What I checked, what I saw, what I ruled out..."
            style={{ ...input, resize: "vertical" }}
          />
          <button
            onClick={() => run(async () => {
              await addCaseNote(selectedCase.case_id, note)
              setNote(""); setOpen(null); setMessage("Triage note saved")
            })}
            disabled={busy || note.trim().length < 5}
            style={{ padding: "5px 12px", border: "1px solid var(--amb)", color: "var(--amb)", background: "transparent", borderRadius: 3, fontSize: 10, cursor: "pointer" }}
          >Save note</button>
          {(selectedCase.triage_notes?.length ?? 0) > 0 && (
            <div style={{ marginTop: 6, fontSize: 11, color: "var(--t3)", fontFamily: "var(--mono)" }}>
              {selectedCase.triage_notes!.length} note(s) on this case
            </div>
          )}
        </div>
      )}

      {btn("Escalate to Tier 2", "escalate")}
      {open === "escalate" && (
        <div style={{ padding: "6px 8px", border: "1px solid var(--red3)", borderRadius: 3, marginBottom: 6 }}>
          <div style={label}>Summary (why tier 2)</div>
          <textarea value={summary} onChange={e => setSummary(e.target.value)} rows={2} style={{ ...input, resize: "vertical" }} />
          <div style={label}>Findings - one per line</div>
          <textarea value={findings} onChange={e => setFindings(e.target.value)} rows={3} style={{ ...input, resize: "vertical" }} />
          <div style={label}>Ruled out - one per line</div>
          <textarea value={ruledOut} onChange={e => setRuledOut(e.target.value)} rows={2} style={{ ...input, resize: "vertical" }} />
          <div style={label}>Evidence - one reference per line</div>
          <textarea value={evidence} onChange={e => setEvidence(e.target.value)} rows={2} style={{ ...input, resize: "vertical" }} />
          <button
            onClick={() => run(async () => {
              await escalateCase(selectedCase.case_id, {
                summary: summary.trim(),
                findings: lines(findings),
                ruled_out: lines(ruledOut),
                evidence: lines(evidence),
              })
              setOpen(null); setMessage("Escalated with handoff pack")
            })}
            disabled={busy}
            style={{ padding: "5px 12px", border: "1px solid var(--red)", color: "var(--red)", background: "transparent", borderRadius: 3, fontSize: 10, cursor: "pointer" }}
          >Escalate</button>
        </div>
      )}

      {btn("Close case", "close")}
      {open === "close" && (
        <div style={{ padding: "6px 8px", border: "1px solid var(--teal3, rgba(88,199,162,0.2))", borderRadius: 3, marginBottom: 6 }}>
          <div style={label}>Outcome</div>
          <select value={outcome} onChange={e => setOutcome(e.target.value)}
            style={{ ...input, marginBottom: 6 }}>
            {CLOSURE_OUTCOMES.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
          <div style={label}>Reason (required, 20+ chars)</div>
          <textarea value={closeNote} onChange={e => setCloseNote(e.target.value)} rows={3}
            placeholder="Why this case is being closed, in one or two sentences..."
            style={{ ...input, resize: "vertical" }} />
          <button
            onClick={() => run(async () => {
              await updateCaseStatus(selectedCase.case_id, { status: "CLOSED", outcome, note: closeNote.trim() })
              patchCase({ status: "CLOSED", closure_outcome: outcome, closure_note: closeNote.trim() })
              setOpen(null); setCloseNote(""); setMessage("Case closed: " + outcome)
            })}
            disabled={busy || closeNote.trim().length < 20}
            style={{ padding: "5px 12px", border: "1px solid var(--teal)", color: "var(--teal)", background: "transparent", borderRadius: 3, fontSize: 10, cursor: "pointer" }}
          >Close case</button>
        </div>
      )}

      <div style={section}>Procedure</div>
      <button
        onClick={() => run(async () => {
          const book = await fetchCasePlaybook(selectedCase.case_id)
          setProcedure({ title: book.title, markdown: book.markdown })
        })}
        disabled={busy}
        style={{ ...input, marginBottom: 6, cursor: "pointer", textAlign: "left" }}
      >{procedure ? "Reload procedure" : "Open procedure for this alert"}</button>
      {procedure && (
        <div style={{
          maxHeight: 220, overflow: "auto", background: "var(--bg3)", border: "1px solid var(--ln2)",
          borderRadius: 3, padding: "6px 8px", marginBottom: 6,
        }}>
          <div style={{ ...label, marginBottom: 4 }}>{procedure.title}</div>
          <pre style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 11, fontFamily: "var(--mono)", color: "var(--t2)", lineHeight: 1.5 }}>
            {procedure.markdown}
          </pre>
        </div>
      )}

      <div style={section}>Ticket classification</div>
      {proposal?.priority && (
        <div style={{
          display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6,
          marginBottom: 6, padding: "6px 8px", background: "var(--bg3)",
          border: "1px solid var(--ln2)", borderRadius: 3,
        }}>
          <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t2)", lineHeight: 1.5 }}>
            Proposed: <b>{proposal.priority}</b>
            <span style={{ color: "var(--t3)" }}> ({proposal.impact_basis} x {proposal.urgency_basis})</span>
          </div>
          <button
            onClick={acceptProposal}
            disabled={busy || closed || !!selectedCase.priority}
            title={selectedCase.priority ? "Priority already confirmed for this case" : "Accept the process proposal"}
            style={{
              fontSize: 10, padding: "3px 8px", borderRadius: 3,
              border: "1px solid var(--teal3)", background: "var(--teal2)", color: "var(--teal)",
              cursor: (busy || closed || !!selectedCase.priority) ? "not-allowed" : "pointer",
              opacity: (busy || closed || !!selectedCase.priority) ? 0.5 : 1, flexShrink: 0,
            }}
          >Accept proposal</button>
        </div>
      )}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
        <select value={category} onChange={e => setCategory(e.target.value)} style={{ ...input, marginBottom: 4 }}>
          {CATEGORIES.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
        </select>
        <select value={impact} onChange={e => setImpact(e.target.value)} style={{ ...input, marginBottom: 4 }}>
          {LEVELS.map(l => <option key={l.value} value={l.value}>impact: {l.label}</option>)}
        </select>
        <select value={urgency} onChange={e => setUrgency(e.target.value)} style={{ ...input, marginBottom: 4 }}>
          {LEVELS.map(l => <option key={l.value} value={l.value}>urgency: {l.label}</option>)}
        </select>
        <button
          onClick={() => run(async () => {
            const res = await classifyCase(
              selectedCase.case_id,
              { category, impact, urgency },
              getAnalyst(),
              priorityReason,
            )
            if (!res.ok) {
              setMessage((res as unknown as { error?: string }).error || "Classification rejected")
              return
            }
            patchCase({
              ticket_category: res.classification.category,
              impact: res.classification.impact,
              urgency: res.classification.urgency,
              priority: res.priority.priority,
              priority_proposed: res.priority_proposed?.priority ?? null,
              priority_decision: (res.priority_decision as "CONFIRMED" | "CHANGED") ?? null,
              priority_reason: res.priority_reason ?? null,
              priority_target_minutes: res.priority.response_target_minutes,
            })
            setMessage(
              `Priority ${res.priority.priority} ${(res.priority_decision || "saved").toLowerCase()}` +
              ` (proposed ${res.priority_proposed?.priority || "?"}). SLA follows the matching help topic.`
            )
          })}
          disabled={busy}
          style={{ padding: "5px 8px", border: "1px solid var(--amb)", color: "var(--amb)", background: "transparent", borderRadius: 3, fontSize: 10, cursor: "pointer" }}
        >Confirm / apply</button>
      </div>
      <input
        value={priorityReason}
        onChange={e => setPriorityReason(e.target.value)}
        placeholder="Reason if you change the proposed priority (required)"
        style={{ ...input, marginTop: 4, marginBottom: 4 }}
      />
      <div style={{ fontSize: 10, color: "var(--t3)", lineHeight: 1.5 }}>
        The process proposes a priority from detection severity x asset criticality.
        The analyst confirms it or changes impact/urgency, and a change needs a reason.
        Do this before opening the ticket if you want the ticket to carry the priority.
        The ticket bridge uses the confirmed priority; the help topic for that
        priority sets the SLA (P1 1h, P2 4h, P3 8h, P4 24h). Without a
        classification the ticket falls back to the severity proposal.
      </div>
      {(selectedCase.priority_decision || selectedCase.priority) && (
        <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", marginTop: 4 }}>
          Priority: {selectedCase.priority || "-"} | proposed {selectedCase.priority_proposed || "-"} | {selectedCase.priority_decision || "not confirmed"}
          {selectedCase.priority_reason ? ` | reason: ${selectedCase.priority_reason}` : ""}
        </div>
      )}

      <div style={section}>Ticketing (manual by design)</div>
      <button
        onClick={() => run(async () => {
          const r = await createTicket(selectedCase.case_id)
          patchCase({ osticket_ticket_id: r.ticket_id, ticket_system: r.local ? "lynx-local" : "osticket" })
          setMessage(r.already ? `Already ticketed: #${r.ticket_id}` : `Ticket #${r.ticket_id} opened`)
        })}
        disabled={busy || !!ticket}
        style={{ ...input, marginBottom: 4, cursor: ticket ? "not-allowed" : "pointer", opacity: ticket ? 0.45 : 1, textAlign: "left" }}
      >{ticket ? `Ticket #${String(ticket)} exists` : "Open osTicket ticket"}</button>
      <div style={{ fontSize: 10, color: "var(--t4)", fontFamily: "var(--mono)", lineHeight: 1.5 }}>
        The analyst decides which case deserves a ticket. There is no automatic bulk export.
      </div>

      {message && (
        <div style={{ marginTop: 8, padding: "4px 8px", borderRadius: 3, fontSize: 11, fontFamily: "var(--mono)", background: "var(--bg3)", color: message.startsWith("Error") ? "var(--red)" : "var(--teal)" }}>
          {message}
        </div>
      )}
    </div>
  )
}
