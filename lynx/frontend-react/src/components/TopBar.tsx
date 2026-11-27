import { useState } from "react"
import { useLynx } from "../LynxContext"
import { getAnalyst, setAnalyst } from "../analyst"

export default function TopBar() {
  const { activeView, selectedCase, selectedBehavior, setSelectedCase, setSelectedBehavior } = useLynx()
  const [analyst, setAnalystState] = useState(getAnalyst())

  return (
    <div style={{
      height: 44, background: "var(--bg1)", borderBottom: "1px solid var(--ln2)",
      display: "flex", alignItems: "center", padding: "0 16px", flexShrink: 0,
    }}>
      <span style={{ fontSize: 14, fontWeight: 600, color: "var(--t1)" }}>Lynx</span>

      {activeView === "investigation" && (selectedCase || selectedBehavior) && (
        <div style={{ display: "flex", alignItems: "center", gap: 6, paddingLeft: 16 }}>
          <button
            onClick={() => { setSelectedCase(null); setSelectedBehavior(null) }}
            style={{
              border: "none", background: "none", padding: 0, cursor: "pointer",
              fontSize: 12, color: "var(--amb)", textDecoration: "underline",
            }}
          >Cases</button>
          {selectedCase && <span style={{ fontSize: 12, color: "var(--t3)" }}>/ {selectedCase.case_id}</span>}
          {selectedBehavior && (
            <span style={{ fontSize: 12, color: "var(--t3)" }}>
              / {selectedBehavior.process_name || selectedBehavior.description || selectedBehavior.behavior_id}
            </span>
          )}
        </div>
      )}

      <div style={{ flex: 1 }} />
      <span style={{ fontSize: 12, color: "var(--t3)", marginRight: 6 }}>Analyst</span>
      <input
        value={analyst}
        onChange={e => setAnalystState(e.target.value)}
        onBlur={e => setAnalystState(setAnalyst(e.target.value))}
        title="Name used when you take a case or save a handover"
        style={{
          width: 120, fontSize: 12, padding: "3px 7px", borderRadius: 3,
          border: "1px solid var(--ln2)", background: "var(--bg1)", color: "var(--t1)",
        }}
      />
    </div>
  )
}
