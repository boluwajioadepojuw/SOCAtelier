import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { fetchActions } from "../api"
import { useLynx } from "../LynxContext"
import { stubBehavior } from "../types"

// Actions are written by the case workflow only:
//   Assign to me        -> ASSIGN
//   Add triage note     -> NOTE
//   Escalate to Tier 2  -> ESCALATE
//   Close case          -> RESOLVED / CONFIRMED_MALICIOUS / FALSE_POSITIVE
// There is deliberately no "block IP" action: containment is done by Tier 2.

type FilterType =
  | "ALL" | "ASSIGN" | "NOTE" | "ESCALATE"
  | "RESOLVED" | "CONFIRMED_MALICIOUS" | "FALSE_POSITIVE"

const BADGE: Record<string, { color: string; bg: string; border: string }> = {
  ASSIGN:             { color: "var(--blue)", bg: "rgba(74,143,196,0.10)",  border: "rgba(74,143,196,0.30)" },
  NOTE:               { color: "var(--grn)",  bg: "rgba(63,160,106,0.10)",  border: "rgba(63,160,106,0.28)" },
  ESCALATE:           { color: "var(--red)",  bg: "rgba(229,83,75,0.10)",   border: "rgba(229,83,75,0.30)" },
  RESOLVED:           { color: "var(--teal)", bg: "rgba(61,184,144,0.10)",  border: "rgba(61,184,144,0.28)" },
  CONFIRMED_MALICIOUS:{ color: "var(--red)",  bg: "rgba(229,83,75,0.10)",   border: "rgba(229,83,75,0.30)" },
  FALSE_POSITIVE:     { color: "var(--grn)",  bg: "rgba(63,160,106,0.10)",  border: "rgba(63,160,106,0.28)" },
}

const LABEL: Record<string, string> = {
  ASSIGN: "Assigned",
  NOTE: "Note",
  ESCALATE: "Escalate",
  RESOLVED: "Resolved",
  CONFIRMED_MALICIOUS: "Confirmed malicious",
  FALSE_POSITIVE: "False positive",
}

function fmtTs(iso: string) {
  return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC"
}

interface Props {
  onNavigateToInvestigation?: () => void
}

export default function ActionsLog({ onNavigateToInvestigation }: Props) {
  const [filter, setFilter] = useState<FilterType>("ALL")
  const { setSelectedBehavior } = useLynx()

  const { data, isLoading, error } = useQuery({
    queryKey: ["actions"],
    queryFn: fetchActions,
    refetchInterval: 15000,
  })

  const actions = data?.actions || []
  const total = data?.total || 0
  const filtered = filter === "ALL" ? actions : actions.filter(a => a.action === filter)

  const filters: { key: FilterType; label: string }[] = [
    { key: "ALL",                 label: "All" },
    { key: "ASSIGN",              label: "Assigned" },
    { key: "NOTE",                label: "Note" },
    { key: "ESCALATE",            label: "Escalate" },
    { key: "RESOLVED",            label: "Resolved" },
    { key: "CONFIRMED_MALICIOUS", label: "Confirmed malicious" },
    { key: "FALSE_POSITIVE",      label: "False positive" },
  ]

  const countFor = (key: FilterType) =>
    key === "ALL" ? actions.length : actions.filter(a => a.action === key).length

  function openBehavior(behaviorId: string) {
    setSelectedBehavior(stubBehavior({ behavior_id: behaviorId }))
    onNavigateToInvestigation?.()
  }

  return (
    <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", background: "var(--bg0)" }}>

      <div style={{ padding: "12px 20px 10px", borderBottom: "1px solid var(--ln)", flexShrink: 0 }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 10 }}>
          <span style={{ fontSize: 14, fontWeight: 600, color: "var(--t1)" }}>Action log</span>
          <span style={{ fontSize: 11, color: "var(--t3)" }}>assignments, notes, escalations and closures</span>
          <span style={{ marginLeft: "auto", fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)", background: "var(--bg3)", border: "1px solid var(--ln2)", padding: "2px 8px", borderRadius: 3 }}>
            {isLoading ? "loading..." : total + " total"}
          </span>
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {filters.map(f => {
            const b = BADGE[f.key] || {}
            const isActive = filter === f.key
            return (
              <button key={f.key} onClick={() => setFilter(f.key)} style={{
                fontSize: 11, padding: "3px 10px", borderRadius: 3, cursor: "pointer",
                border: "1px solid " + (isActive ? (b.border || "var(--teal3)") : "var(--ln2)"),
                background: isActive ? (b.bg || "var(--teal2)") : "transparent",
                color: isActive ? (b.color || "var(--teal)") : "var(--t3)",
                fontWeight: isActive ? 600 : 400,
              }}>
                {f.label}
                <span style={{ marginLeft: 6, color: "var(--t4)", fontFamily: "var(--mono)" }}>{countFor(f.key)}</span>
              </button>
            )
          })}
        </div>
      </div>

      <div style={{ flex: 1, overflowY: "auto" }}>
        {error && <div style={{ padding: 20, fontSize: 12, color: "var(--red)" }}>Failed to load actions</div>}
        {!isLoading && filtered.length === 0 && (
          <div style={{ padding: "28px 20px", color: "var(--t3)" }}>
            <div style={{ fontSize: 12, color: "var(--t2)", marginBottom: 6 }}>
              {filter === "ALL" ? "No actions recorded yet." : "No actions match this filter."}
            </div>
            <div style={{ fontSize: 11, lineHeight: 1.6 }}>
              Actions appear here when you assign a case, add a triage note, escalate it to Tier 2,
              or close it with an outcome.
            </div>
          </div>
        )}
        {filtered.length > 0 && (
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ background: "var(--bg1)", position: "sticky", top: 0, zIndex: 1 }}>
                {["Behaviour", "Case", "Action", "Note", "Analyst", "Timestamp"].map(h => (
                  <th key={h} style={{
                    textAlign: "left", padding: "7px 14px", fontSize: 11,
                    fontWeight: 600, color: "var(--t3)", borderBottom: "1px solid var(--ln2)",
                  }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map((a, i) => {
                const badge = BADGE[a.action] || BADGE.NOTE
                return (
                  <tr key={a.action_id || i} style={{
                    borderBottom: "1px solid var(--ln)",
                    borderLeft: a.action === "ESCALATE" ? "2px solid var(--red)" : "2px solid transparent",
                  }}>
                    <td style={{ padding: "9px 14px" }}>
                      {a.behavior_id ? (
                        <span onClick={() => openBehavior(a.behavior_id!)}
                          style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--blue)", cursor: "pointer", textDecoration: "underline" }}
                          title="Click to investigate">{a.behavior_id}</span>
                      ) : <span style={{ fontSize: 10, color: "var(--t4)", fontFamily: "var(--mono)" }}>-</span>}
                    </td>
                    <td style={{ padding: "9px 14px", fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)" }}>{a.case_id || "-"}</td>
                    <td style={{ padding: "9px 14px" }}>
                      <span style={{
                        fontSize: 10, fontFamily: "var(--mono)", padding: "2px 7px", borderRadius: 2,
                        color: badge.color, background: badge.bg, border: "1px solid " + badge.border, whiteSpace: "nowrap",
                      }} title={a.action}>{LABEL[a.action] || a.action}</span>
                    </td>
                    <td style={{ padding: "9px 14px", fontSize: 12, color: "var(--t1)", maxWidth: 520 }}>
                      {a.note || <span style={{ color: "var(--t4)" }}>-</span>}
                    </td>
                    <td style={{ padding: "9px 14px", fontSize: 11, color: "var(--t2)" }}>{a.actor || "-"}</td>
                    <td style={{ padding: "9px 14px", fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", whiteSpace: "nowrap" }}>
                      {a.timestamp ? fmtTs(a.timestamp) : "-"}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
