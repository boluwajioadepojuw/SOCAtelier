import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { createTicket, fetchCases } from "../api"
import type { Case } from "../types"

const SEV_COLOR: Record<string, string> = {
  HIGH: "var(--red)",
  CRITICAL: "var(--red)",
  MEDIUM: "var(--amb)",
  MED: "var(--amb)",
  LOW: "var(--t2)",
}

export default function Tickets() {
  const qc = useQueryClient()
  const [busy, setBusy] = useState<string | null>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const { data: cases = [] } = useQuery({
    queryKey: ["cases"],
    queryFn: fetchCases,
    refetchInterval: 30000,
  })

  async function openTicket(caseId: string) {
    setBusy(caseId)
    setMsg(null)
    try {
      const r = await createTicket(caseId)
      setMsg(r.already ? `${caseId}: ticket #${r.ticket_id} already existed` : `${caseId}: ticket #${r.ticket_id} opened`)
      await qc.invalidateQueries({ queryKey: ["cases"] })
    } catch (e) {
      setMsg(`${caseId}: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setBusy(null)
    }
  }

  const ticketed = cases.filter((c: Case) => c.osticket_ticket_id != null)
  const unticketed = cases.filter((c: Case) => c.osticket_ticket_id == null)

  return (
    <div style={{ flex: 1, overflow: "auto", background: "var(--bg0)", padding: "14px 16px" }}>
      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", marginBottom: 10 }}>
        <div>
          <span style={{ fontSize: 13, fontWeight: 600, color: "var(--t1)", letterSpacing: "normal" }}>Ticket board</span>
          <span style={{ marginLeft: 10, fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)" }}>
            Lynx cases &harr; osTicket tickets
          </span>
        </div>
        <a
          href="http://localhost:8080/scp/tickets.php"
          target="_blank"
          rel="noreferrer"
          style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--teal)", textDecoration: "none", border: "1px solid var(--teal3)", padding: "4px 10px", borderRadius: 3 }}
        >
          open osTicket queue &#8599;
        </a>
      </div>

      <div style={{ fontSize: 11, color: "var(--t3)", margin: "10px 0 8px" }}>{ticketed.length} linked &middot; {unticketed.length} without a ticket</div>

      <div style={{ background: "var(--bg1)", border: "1px solid var(--ln2)", borderRadius: 4, padding: "10px 14px", margin: "0 0 12px" }}>
        <div style={{ fontSize: 12, fontWeight: 600, color: "var(--t1)", marginBottom: 4 }}>How ticketing works here</div>
        <div style={{ fontSize: 11, color: "var(--t2)", lineHeight: 1.7 }}>
          <b>Ticket first:</b> a case without a ticket shows <b>Create ticket</b> in the case header. Create it
          before assigning, writing triage notes, escalating or closing - the console blocks those actions until
          the ticket exists. All the seeded cases already have tickets; new cases do not.
          <br />
          You choose a case that deserves a ticket and click <b>open ticket</b> in its row
          (or use the case view: intel panel &rarr; Actions &rarr; Open osTicket ticket). Lynx stores the ticket number
          on the case; the ticket itself (assignment, agent, replies, SLA, status) lives in osTicket.
          <br />
          The osTicket help desk is configured like a real SOC service desk: departments <b>SOC - Tier 1</b>,
          <b>SOC - Tier 2</b> and <b>NOC - Network Operations</b>; help topics for phishing, malware, access and availability;
          SLA plans P1 to P4; canned responses for acknowledgement, escalation and closure.
          <br />
          <b>To assign a ticket:</b> open the osTicket queue, log in as an analyst (for example <code>badepoju</code> or
          <code>gfontana</code>), open the ticket and use <b>Assign</b> to pick an Agent or Team. Case ownership in Lynx is
          separate from ticket assignment.
        </div>
      </div>
      {msg && (
        <div style={{ fontSize: 11, fontFamily: "var(--mono)", marginBottom: 8, color: msg.includes("ticket #") ? "var(--teal)" : "var(--red)" }}>{msg}</div>
      )}

      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, fontFamily: "var(--mono)" }}>
        <thead>
          <tr style={{ color: "var(--t3)", textAlign: "left", fontSize: 11, letterSpacing: "normal", textTransform: "none" }}>
            <th style={th}>Case</th>
            <th style={th}>Severity</th>
            <th style={th}>Risk</th>
            <th style={th}>Host</th>
            <th style={th}>Behaviors</th>
            <th style={th}>osTicket</th>
            <th style={th}></th>
          </tr>
        </thead>
        <tbody>
          {cases.map((c: Case) => {
            const sev = (c.highest_severity || c.severity || "-").toUpperCase()
            return (
              <tr key={c.case_id} style={{ borderTop: "1px solid var(--ln2)" }}>
                <td style={{ ...td, color: "var(--t1)" }}>{c.case_id}</td>
                <td style={{ ...td, color: SEV_COLOR[sev] || "var(--t2)" }}>{sev}</td>
                <td style={td}>{c.risk_score.toLocaleString()}</td>
                <td style={{ ...td, color: "var(--t2)" }}>{c.grouped_by?.shared_host || "-"}</td>
                <td style={td}>{c.behavior_count}</td>
                <td style={{ ...td }}>
                  {c.osticket_ticket_id != null ? (
                    c.ticket_system === "lynx-local" ? (
                      <span style={{ color: "var(--amb)" }}>
                        {String(c.osticket_ticket_id)} <span style={{ fontSize: 10, color: "var(--t3)" }}>local</span>
                      </span>
                    ) : (
                      <a
                        href={`http://localhost:8080/scp/tickets.php?a=search&query=${c.osticket_ticket_id}`}
                        target="_blank"
                        rel="noreferrer"
                        style={{ color: "var(--teal)", textDecoration: "none" }}
                      >
                        #{c.osticket_ticket_id} &#8599;
                      </a>
                    )
                  ) : (
                    <button
                      onClick={() => openTicket(c.case_id)}
                      disabled={busy === c.case_id}
                      style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--teal)", background: "transparent", border: "1px solid var(--teal3)", borderRadius: 3, padding: "2px 8px", cursor: busy === c.case_id ? "not-allowed" : "pointer", opacity: busy === c.case_id ? 0.5 : 1 }}
                    >{busy === c.case_id ? "opening..." : "open ticket"}</button>
                  )}
                </td>
                <td style={{ ...td, textAlign: "right" }}>
                  <span
                    style={{
                      color: c.osticket_ticket_id != null ? "var(--teal)" : "var(--t3)",
                      border: `1px solid ${c.osticket_ticket_id != null ? "var(--teal3)" : "var(--ln3)"}`,
                      padding: "1px 6px", borderRadius: 3, fontSize: 11,
                    }}
                  >
                    {c.osticket_ticket_id != null ? "linked" : "unlinked"}
                  </span>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>

      <div style={{ marginTop: 16, fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", borderTop: "1px solid var(--ln2)", paddingTop: 10 }}>
        The ticket number lives on the Lynx case document; the Lynx case lives in the ticket body. One loop, two tools.
      </div>
    </div>
  )
}

const th: React.CSSProperties = { padding: "5px 8px", borderBottom: "1px solid var(--ln2)" }
const td: React.CSSProperties = { padding: "7px 8px", color: "var(--t2)" }
