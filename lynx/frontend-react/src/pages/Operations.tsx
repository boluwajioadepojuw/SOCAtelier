import { useEffect, useState } from "react"
import { getAnalyst } from "../analyst"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { fetchNocStatus, fetchShift, runNocCheck, saveHandover } from "../api"
import type { Handover, NocHost } from "../api"

// NOC/SOC operator view: availability of the lab hosts + the end-of-shift
// handover. Both are human actions: the checks run when the operator asks, and
// the handover is written by the operator, never generated.

const STATUS_COLOR: Record<string, string> = {
  UP: "var(--teal)",
  DEGRADED: "var(--amb)",
  DOWN: "var(--red)",
}

const card: React.CSSProperties = {
  background: "var(--bg1)", border: "1px solid var(--ln2)", borderRadius: 4,
  padding: "12px 16px", marginBottom: 14,
}

const heading: React.CSSProperties = {
  fontSize: 11, fontFamily: "var(--mono)", letterSpacing: "normal",
  color: "var(--t3)", textTransform: "none", marginBottom: 8,
}

const input: React.CSSProperties = {
  background: "var(--bg3)", border: "1px solid var(--ln2)", borderRadius: 3,
  color: "var(--t1)", fontSize: 10, padding: "5px 8px",
  fontFamily: "var(--mono)", outline: "none",
}

export default function Operations() {
  const qc = useQueryClient()
  const [segment, setSegment] = useState("")
  const [analyst, setAnalyst] = useState(getAnalyst())
  const [note, setNote] = useState("")
  const [busy, setBusy] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  const noc = useQuery({ queryKey: ["noc"], queryFn: fetchNocStatus, refetchInterval: 60000 })
  const shift = useQuery({ queryKey: ["shift", segment], queryFn: () => fetchShift(segment) })

  // The server decides the current shift (23-07 at midnight, etc.). Use its
  // answer instead of hardcoding a segment that may be hours out of date.
  useEffect(() => {
    if (!segment && shift.data?.segment) setSegment(shift.data.segment)
  }, [segment, shift.data?.segment])

  async function doCheck() {
    setBusy("noc"); setMessage(null)
    try {
      const res = await runNocCheck()
      await qc.invalidateQueries({ queryKey: ["noc"] })
      const down = res.hosts.filter(h => h.status === "DOWN").length
      setMessage(`Checks done: ${res.checks} checks on ${res.hosts.length} hosts` + (down ? `, ${down} DOWN` : ", all reachable"))
    } catch (e) {
      setMessage("Error: " + (e instanceof Error ? e.message : String(e)))
    } finally { setBusy(null) }
  }

  async function doHandover() {
    setBusy("shift"); setMessage(null)
    try {
      const res = await saveHandover({ analyst, note, segment })
      await qc.invalidateQueries({ queryKey: ["shift"] })
      setNote("")
      setMessage("Handover saved for shift " + res.handover.shift_id)
    } catch (e) {
      setMessage("Error: " + (e instanceof Error ? e.message : String(e)))
    } finally { setBusy(null) }
  }

  const hosts: NocHost[] = noc.data?.hosts ?? []
  const snapshot = shift.data?.snapshot
  const last: Handover | null = shift.data?.last_handover ?? null

  return (
    <div style={{ flex: 1, overflow: "auto", background: "var(--bg0)", padding: "16px 20px" }}>
      <div style={{ fontSize: 13, fontWeight: 600, color: "var(--t1)", marginBottom: 4 }}>Operations</div>
      <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)", marginBottom: 14 }}>
        availability monitoring and shift handover - the NOC half of the operator role
      </div>

      {message && (
        <div style={{ ...card, padding: "6px 10px", fontSize: 10, fontFamily: "var(--mono)", color: message.startsWith("Error") ? "var(--red)" : "var(--teal)" }}>{message}</div>
      )}

      {/* ── NOC availability ── */}
      <div style={card}>
        <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", marginBottom: 8 }}>
          <div style={heading}>NOC | availability</div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <span style={{ fontSize: 11, color: "var(--t3)", fontFamily: "var(--mono)" }}>
              {noc.data?.checked_at ? "last check " + new Date(noc.data.checked_at).toISOString().slice(11, 19) + "Z" : (noc.data?.note || "no checks yet")}
            </span>
            <button onClick={doCheck} disabled={busy === "noc"} style={{
              ...input, cursor: busy === "noc" ? "not-allowed" : "pointer",
              border: "1px solid var(--teal3)", color: "var(--teal)", fontSize: 11,
            }}>{busy === "noc" ? "checking..." : "run checks now"}</button>
          </div>
        </div>

        {hosts.length === 0 ? (
          <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)" }}>
            No availability data. Press "run checks now": the probe pings the hosts and opens TCP ports, then writes to lynx-noc.
          </div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 10, fontFamily: "var(--mono)" }}>
            <thead>
              <tr style={{ color: "var(--t3)", textAlign: "left", fontSize: 11, textTransform: "none", letterSpacing: "normal" }}>
                <th style={{ padding: "4px 8px" }}>host</th>
                <th style={{ padding: "4px 8px" }}>criticality</th>
                <th style={{ padding: "4px 8px" }}>status</th>
                <th style={{ padding: "4px 8px" }}>checks</th>
                <th style={{ padding: "4px 8px" }}>latency</th>
                <th style={{ padding: "4px 8px" }}>detail</th>
              </tr>
            </thead>
            <tbody>
              {hosts.map(h => (
                <tr key={h.host} style={{ borderTop: "1px solid var(--ln2)" }}>
                  <td style={{ padding: "5px 8px", color: "var(--t1)" }}>{h.host}</td>
                  <td style={{ padding: "5px 8px", color: "var(--t3)" }}>{h.criticality || "-"}</td>
                  <td style={{ padding: "5px 8px", color: STATUS_COLOR[h.status] || "var(--t2)" }}>{h.status}</td>
                  <td style={{ padding: "5px 8px", color: "var(--t2)" }}>{h.checks_passed}/{h.checks_total}</td>
                  <td style={{ padding: "5px 8px", color: "var(--t2)" }}>{h.latency_ms != null ? h.latency_ms + " ms" : "-"}</td>
                  <td style={{ padding: "5px 8px", color: "var(--t3)", fontSize: 11 }}>
                    {h.checks.map(c => c.check + (c.ok ? " ok" : " FAIL")).join(" | ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* ── Shift handover ── */}
      <div style={card}>
        <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", marginBottom: 8 }}>
          <div style={heading}>Shift | handover</div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <span style={{ fontSize: 11, color: "var(--t3)", fontFamily: "var(--mono)" }}>{shift.data?.shift_id || ""}</span>
            <select value={segment} onChange={e => setSegment(e.target.value)} style={{ ...input, fontSize: 11 }}>
              {(shift.data?.segments || ["07-15", "15-23", "23-07"]).map(s => <option key={s} value={s}>{s}</option>)}
            </select>
            <input value={analyst} onChange={e => setAnalyst(e.target.value)} style={{ ...input, width: 110, fontSize: 11 }} placeholder="analyst" />
          </div>
        </div>

        {snapshot && (
          <div style={{ display: "flex", gap: 18, marginBottom: 8, fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)" }}>
            <span>open: <strong style={{ color: "var(--t1)" }}>{snapshot.open_count}</strong></span>
            <span>escalated: <strong style={{ color: "var(--red)" }}>{snapshot.escalated_count}</strong></span>
            <span>closed: <strong style={{ color: "var(--teal)" }}>{snapshot.closed_count}</strong></span>
          </div>
        )}

        {snapshot && snapshot.open_cases.length > 0 && (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 10, fontFamily: "var(--mono)", marginBottom: 8 }}>
            <thead>
              <tr style={{ color: "var(--t3)", textAlign: "left", fontSize: 11, textTransform: "none" }}>
                <th style={{ padding: "4px 8px" }}>case</th>
                <th style={{ padding: "4px 8px" }}>status</th>
                <th style={{ padding: "4px 8px" }}>owner</th>
                <th style={{ padding: "4px 8px" }}>class</th>
                <th style={{ padding: "4px 8px" }}>criticality</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.open_cases.map(c => (
                <tr key={c.case_id} style={{ borderTop: "1px solid var(--ln2)" }}>
                  <td style={{ padding: "4px 8px", color: "var(--t1)" }}>{c.case_id}</td>
                  <td style={{ padding: "4px 8px", color: "var(--t2)" }}>{c.status}</td>
                  <td style={{ padding: "4px 8px", color: "var(--t2)" }}>{c.assignee || "unassigned"}</td>
                  <td style={{ padding: "4px 8px", color: "var(--amb)" }}>{c.priority || "-"}</td>
                  <td style={{ padding: "4px 8px", color: "var(--t3)" }}>{c.criticality || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <textarea
          value={note}
          onChange={e => setNote(e.target.value)}
          rows={4}
          placeholder="What the next shift needs to know: open cases, escalations, closed false positives, things to watch..."
          style={{ ...input, width: "100%", resize: "vertical", boxSizing: "border-box", marginBottom: 6 }}
        />
        <button onClick={doHandover} disabled={busy === "shift" || note.trim().length < 10} style={{
          ...input, cursor: note.trim().length < 10 ? "not-allowed" : "pointer",
          border: "1px solid var(--teal3)", color: "var(--teal)", fontSize: 10, padding: "5px 12px",
          opacity: note.trim().length < 10 ? 0.5 : 1,
        }}>{busy === "shift" ? "saving..." : "save handover"}</button>

        {last && (
          <div style={{ marginTop: 10, padding: "8px 10px", background: "var(--bg3)", border: "1px solid var(--ln2)", borderRadius: 3 }}>
            <div style={{ ...heading, marginBottom: 4 }}>Last handover | {last.shift_id} | {last.analyst}</div>
            <div style={{ fontSize: 10, color: "var(--t2)", whiteSpace: "pre-wrap", lineHeight: 1.5 }}>{last.note}</div>
            <div style={{ fontSize: 11, color: "var(--t3)", fontFamily: "var(--mono)", marginTop: 4 }}>
              open {last.snapshot.open_count} | escalated {last.snapshot.escalated_count} | closed {last.snapshot.closed_count}
              {last.saved_at ? " | saved " + last.saved_at.slice(0, 16).replace("T", " ") : ""}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
