import { useState } from "react"
import { useQueryClient } from "@tanstack/react-query"
import { addCaseNote, assignCase, escalateCase, updateCaseStatus } from "../api"
import { getAnalyst } from "../analyst"
import type { Case } from "../types"

// Manual actions available on every case. These are the four things an L1
// analyst does: take the case, write a note, escalate it, close it.
// Every button calls the same API the browser console would, and the audit
// trail records who did it and what they wrote.

const CLOSURE_OUTCOMES = [
  { key: "FALSE_POSITIVE", label: "False positive - detection fired on legitimate activity" },
  { key: "BENIGN_ACTIVITY", label: "Benign activity - real but authorised" },
  { key: "TRUE_POSITIVE", label: "True positive - confirmed malicious" },
  { key: "DUPLICATE", label: "Duplicate - same root cause as another case" },
  { key: "INSUFFICIENT_EVIDENCE", label: "Insufficient evidence - cannot decide" },
]

type Dialog = "note" | "escalate" | "close" | null

const inputStyle = {
  width: "100%", fontSize: 12, padding: "6px 8px", borderRadius: 3,
  border: "1px solid var(--ln2)", background: "var(--bg1)", color: "var(--t1)",
  fontFamily: "inherit", boxSizing: "border-box" as const,
}

function lines(text: string) {
  return text.split("\n").map(s => s.trim()).filter(Boolean)
}

export default function CaseActions({ selectedCase, setSelectedCase }: {
  selectedCase: Case
  setSelectedCase: (c: Case) => void
}) {
  const qc = useQueryClient()
  const [dialog, setDialog] = useState<Dialog>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)

  const [note, setNote] = useState("")
  const [summary, setSummary] = useState("")
  const [findings, setFindings] = useState("")
  const [ruledOut, setRuledOut] = useState("")
  const [evidence, setEvidence] = useState("")
  const [outcome, setOutcome] = useState("")
  const [closeNote, setCloseNote] = useState("")

  const closed = (selectedCase.status || "").toUpperCase() === "CLOSED"
  const escalated = (selectedCase.status || "").toUpperCase() === "ESCALATED"

  function refresh(caseId: string) {
    qc.invalidateQueries({ queryKey: ["cases"] })
    qc.invalidateQueries({ queryKey: ["actions"] })
    qc.invalidateQueries({ queryKey: ["shift"] })
    qc.invalidateQueries({ queryKey: ["behaviors", caseId] })
  }

  function reset() {
    setError(null)
    setInfo(null)
    setDialog(null)
    setNote("")
    setSummary("")
    setFindings("")
    setRuledOut("")
    setEvidence("")
    setOutcome("")
    setCloseNote("")
  }

  async function doAssign() {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      const actor = getAnalyst()
      const r = await assignCase(selectedCase.case_id, actor)
      if (!r.ok) throw new Error("Assignment failed")
      setSelectedCase({ ...selectedCase, assignee: r.assignee })
      setInfo("Case assigned to " + r.assignee)
      refresh(selectedCase.case_id)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  async function saveNote() {
    if (note.trim().length < 5) { setError("Write at least 5 characters."); return }
    setBusy(true); setError(null)
    try {
      await addCaseNote(selectedCase.case_id, note.trim(), getAnalyst())
      reset()
      setInfo("Triage note added.")
      refresh(selectedCase.case_id)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  async function saveEscalation() {
    const findingsLines = lines(findings)
    const ruledOutLines = lines(ruledOut)
    const evidenceLines = lines(evidence)
    if (summary.trim().length < 10) { setError("Summary is required (at least 10 characters)."); return }
    if (!findingsLines.length) { setError("Add at least one finding."); return }
    if (!ruledOutLines.length) { setError("Add at least one ruled-out item."); return }
    if (!evidenceLines.length) { setError("Add at least one evidence item."); return }
    setBusy(true); setError(null)
    try {
      await escalateCase(selectedCase.case_id, {
        summary: summary.trim(),
        findings: findingsLines,
        ruled_out: ruledOutLines,
        evidence: evidenceLines,
        actor: getAnalyst(),
      })
      setSelectedCase({ ...selectedCase, status: "ESCALATED" })
      reset()
      setInfo("Escalated to Tier 2 with the handoff pack.")
      refresh(selectedCase.case_id)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  async function saveClosure() {
    if (!outcome) { setError("Choose a closure outcome."); return }
    if (closeNote.trim().length < 20) { setError("Closure note needs at least 20 characters."); return }
    setBusy(true); setError(null)
    try {
      await updateCaseStatus(selectedCase.case_id, {
        status: "CLOSED", outcome, note: closeNote.trim(), actor: getAnalyst(),
      })
      setSelectedCase({ ...selectedCase, status: "CLOSED", closure_outcome: outcome, closure_note: closeNote.trim() })
      reset()
      setInfo("Case closed.")
      refresh(selectedCase.case_id)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const btn = (label: string, onClick: () => void, disabled = false) => (
    <button
      onClick={onClick}
      disabled={disabled || busy}
      style={{
        fontSize: 11, padding: "4px 10px", borderRadius: 3, cursor: disabled ? "not-allowed" : "pointer",
        border: "1px solid var(--ln2)", background: "var(--bg1)", color: disabled ? "var(--t4)" : "var(--t1)",
        opacity: disabled ? 0.6 : 1,
      }}
    >{label}</button>
  )

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
      <button
        onClick={doAssign}
        disabled={busy || closed}
        style={{
          fontSize: 11, padding: "4px 10px", borderRadius: 3,
          cursor: closed ? "not-allowed" : "pointer",
          border: selectedCase.assignee ? "1px solid var(--teal3)" : "1px solid var(--amb3)",
          background: selectedCase.assignee ? "var(--teal2)" : "var(--amb2)",
          color: selectedCase.assignee ? "var(--teal)" : "var(--amb)",
          opacity: busy || closed ? 0.6 : 1,
        }}
      >
        {selectedCase.assignee ? "Owner: " + selectedCase.assignee + " (reassign)" : "Assign to me"}
      </button>
      {btn("Add note", () => { reset(); setDialog("note") }, closed)}
      {btn("Escalate", () => { reset(); setDialog("escalate") }, closed || escalated)}
      {btn("Close case", () => { reset(); setDialog("close") }, closed)}
      {info && <span style={{ fontSize: 11, color: "var(--teal)" }}>{info}</span>}
      {error && dialog === null && <span style={{ fontSize: 11, color: "var(--red)" }}>{error}</span>}

      {dialog && (
        <div style={{
          position: "fixed", inset: 0, background: "rgba(15,23,42,0.35)",
          display: "flex", alignItems: "flex-start", justifyContent: "center", paddingTop: 80, zIndex: 50,
        }}>
          <div style={{
            width: 520, maxWidth: "92vw", background: "var(--bg1)", border: "1px solid var(--ln3)",
            borderRadius: 4, boxShadow: "0 8px 30px rgba(0,0,0,0.18)", padding: 16,
          }}>
            <div style={{ display: "flex", alignItems: "baseline", marginBottom: 12 }}>
              <span style={{ fontSize: 13, fontWeight: 600, color: "var(--t1)" }}>
                {dialog === "note" ? "Add triage note" : dialog === "escalate" ? "Escalate to Tier 2" : "Close case"}
              </span>
              <span style={{ fontSize: 11, color: "var(--t3)", marginLeft: 8 }}>{selectedCase.case_id}</span>
            </div>

            {dialog === "note" && (
              <textarea
                value={note} onChange={e => setNote(e.target.value)} rows={5}
                placeholder="What did you check, and what did you see?"
                style={{ ...inputStyle, resize: "vertical" }}
              />
            )}

            {dialog === "escalate" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <label style={{ fontSize: 11, color: "var(--t2)" }}>Summary *</label>
                <textarea value={summary} onChange={e => setSummary(e.target.value)} rows={2}
                  placeholder="One paragraph: what happened on this host" style={{ ...inputStyle, resize: "vertical" }} />
                <label style={{ fontSize: 11, color: "var(--t2)" }}>Findings (one per line) *</label>
                <textarea value={findings} onChange={e => setFindings(e.target.value)} rows={3}
                  placeholder="Registry run key written by powershell" style={{ ...inputStyle, resize: "vertical" }} />
                <label style={{ fontSize: 11, color: "var(--t2)" }}>Ruled out (one per line) *</label>
                <textarea value={ruledOut} onChange={e => setRuledOut(e.target.value)} rows={2}
                  placeholder="Monitoring agent activity is expected on this host" style={{ ...inputStyle, resize: "vertical" }} />
                <label style={{ fontSize: 11, color: "var(--t2)" }}>Evidence (one per line) *</label>
                <textarea value={evidence} onChange={e => setEvidence(e.target.value)} rows={2}
                  placeholder="Process tree: cmd.exe -> splunk.exe -> btool.exe" style={{ ...inputStyle, resize: "vertical" }} />
              </div>
            )}

            {dialog === "close" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <label style={{ fontSize: 11, color: "var(--t2)" }}>Outcome</label>
                <select value={outcome} onChange={e => setOutcome(e.target.value)} style={inputStyle}>
                  <option value="">Choose an outcome...</option>
                  {CLOSURE_OUTCOMES.map(o => <option key={o.key} value={o.key}>{o.label}</option>)}
                </select>
                <label style={{ fontSize: 11, color: "var(--t2)" }}>Closure note (at least 20 characters)</label>
                <textarea value={closeNote} onChange={e => setCloseNote(e.target.value)} rows={4}
                  placeholder="Why is this the right outcome?" style={{ ...inputStyle, resize: "vertical" }} />
              </div>
            )}

            {error && <div style={{ fontSize: 11, color: "var(--red)", marginTop: 8 }}>{error}</div>}

            <div style={{ display: "flex", gap: 8, marginTop: 14, justifyContent: "flex-end" }}>
              <button onClick={reset} disabled={busy} style={{ ...inputStyle, width: "auto", cursor: "pointer" }}>Cancel</button>
              <button
                onClick={dialog === "note" ? saveNote : dialog === "escalate" ? saveEscalation : saveClosure}
                disabled={busy}
                style={{
                  width: "auto", cursor: "pointer", fontSize: 12, padding: "6px 14px", borderRadius: 3,
                  border: "1px solid var(--amb3)", background: "var(--amb2)", color: "var(--amb)",
                  opacity: busy ? 0.6 : 1,
                }}
              >{busy ? "Saving..." : dialog === "note" ? "Save note" : dialog === "escalate" ? "Escalate case" : "Close case"}</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
