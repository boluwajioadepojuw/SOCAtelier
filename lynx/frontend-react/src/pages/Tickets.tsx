import { useQuery } from "@tanstack/react-query"
import { fetchCases } from "../api"
import type { Case } from "../types"

const SEV_COLOR: Record<string, string> = {
  HIGH: "var(--red)",
  CRITICAL: "var(--red)",
  MEDIUM: "var(--amb)",
  MED: "var(--amb)",
  LOW: "var(--t2)",
}

export default function Tickets() {
  const { data: cases = [] } = useQuery({
    queryKey: ["cases"],
    queryFn: fetchCases,
    refetchInterval: 30000,
  })

  const ticketed = cases.filter((c: Case) => c.osticket_ticket_id != null)
  const unticketed = cases.filter((c: Case) => c.osticket_ticket_id == null)

  return (
    <div style={{ flex: 1, overflow: "auto", background: "var(--bg0)", padding: "14px 16px" }}>
      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", marginBottom: 10 }}>
        <div>
          <span style={{ fontSize: 13, fontWeight: 600, color: "var(--t1)", letterSpacing: "0.04em" }}>Ticket board</span>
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

      <div style={{ fontSize: 9.5, fontFamily: "var(--mono)", letterSpacing: "0.08em", color: "var(--t3)", textTransform: "uppercase", margin: "12px 0 6px" }}>
        {ticketed.length} linked &middot; {unticketed.length} waiting for export
      </div>

      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, fontFamily: "var(--mono)" }}>
        <thead>
          <tr style={{ color: "var(--t3)", textAlign: "left", fontSize: 9.5, letterSpacing: "0.08em", textTransform: "uppercase" }}>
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
            const sev = (c.highest_severity || c.severity || "—").toUpperCase()
            return (
              <tr key={c.case_id} style={{ borderTop: "1px solid var(--ln2)" }}>
                <td style={{ ...td, color: "var(--t1)" }}>{c.case_id}</td>
                <td style={{ ...td, color: SEV_COLOR[sev] || "var(--t2)" }}>{sev}</td>
                <td style={td}>{c.risk_score.toLocaleString()}</td>
                <td style={{ ...td, color: "var(--t2)" }}>{c.grouped_by?.shared_host || "—"}</td>
                <td style={td}>{c.behavior_count}</td>
                <td style={{ ...td }}>
                  {c.osticket_ticket_id != null ? (
                    <a
                      href={`http://localhost:8080/scp/tickets.php?number=${c.osticket_ticket_id}`}
                      target="_blank"
                      rel="noreferrer"
                      style={{ color: "var(--teal)", textDecoration: "none" }}
                    >
                      #{c.osticket_ticket_id} &#8599;
                    </a>
                  ) : (
                    <span style={{ color: "var(--t3)" }}>pending</span>
                  )}
                </td>
                <td style={{ ...td, textAlign: "right" }}>
                  <span
                    style={{
                      color: c.osticket_ticket_id != null ? "var(--teal)" : "var(--t3)",
                      border: `1px solid ${c.osticket_ticket_id != null ? "var(--teal3)" : "var(--ln3)"}`,
                      padding: "1px 6px", borderRadius: 3, fontSize: 9,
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
