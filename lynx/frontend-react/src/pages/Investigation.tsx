import { useState } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useLynx } from "../LynxContext"
import { assignCase, fetchCaseBehaviors, fetchCaseDiagnostics, fetchCaseRawEvents, fetchProcessTree } from "../api"
import { getAnalyst } from "../analyst"
import ProcessTree from "../components/ProcessTree"
import type { ApiTreeData } from "../components/ProcessTree"
import CrossLayerTab from "./CrossLayerTab"
import type { Behavior, DetectionReason } from "../types"

const TACTIC_COLOR: Record<string, string> = {
  exec: "#4a8fc4",
  disc: "#7b6dd4",
  pers: "#c47a8a",
  def:  "#c98a3a",
}

const TL_COLORS: Record<string, string> = {
  disc: "#7b6dd4",
  exec: "#4a8fc4",
  pers: "#c47a8a",
}

// Cross-layer moved to tab 1 (was tab 4).
// It is the strongest screen and was buried last. Most viewers never reached it.
// New order: Process tree | Cross-layer | Timeline | Detection logic | Raw events
const TABS = ["Process tree", "Cross-layer", "Timeline", "Detection logic", "Raw events"]

export default function Investigation() {
  const { selectedCase, setSelectedCase, selectedBehavior } = useLynx()
  const [activeTab, setActiveTab] = useState(0)
  const [assignBusy, setAssignBusy] = useState(false)
  const qc = useQueryClient()

  // Claim the case for the analyst named in the top bar. Same API as the
  // workflow panel, but in the header so it is impossible to miss.
  async function assignToMe() {
    if (!selectedCase || assignBusy) return
    setAssignBusy(true)
    try {
      const r = await assignCase(selectedCase.case_id, getAnalyst())
      if (r.ok) {
        setSelectedCase({ ...selectedCase, assignee: r.assignee })
        qc.invalidateQueries({ queryKey: ["cases"] })
        qc.invalidateQueries({ queryKey: ["shift"] })
      }
    } finally {
      setAssignBusy(false)
    }
  }

  const behaviorsQuery = useQuery({
    queryKey: ["behaviors", selectedCase?.case_id],
    queryFn: () => fetchCaseBehaviors(selectedCase!.case_id),
    enabled: !!selectedCase,
    staleTime: 30000,
  })

  const behaviors_desc = behaviorsQuery.data
    ? [...behaviorsQuery.data].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    : []
  const latestBehavior = behaviors_desc[0]
  const targetBehavior = selectedBehavior?.behavior_id ? selectedBehavior : latestBehavior

  const treeQuery = useQuery({
    queryKey: ["tree", targetBehavior?.behavior_id, targetBehavior?.timestamp],
    queryFn: () => fetchProcessTree(targetBehavior!.behavior_id, targetBehavior!.timestamp),
    enabled: !!targetBehavior?.behavior_id,
    staleTime: 60000,
  })

  // Which data sources exist for this case: explains an empty tab instead of
  // making it look broken (replay cases never had raw telemetry archived).
  const diagQuery = useQuery({
    queryKey: ["diagnostics", selectedCase?.case_id],
    queryFn: () => fetchCaseDiagnostics(selectedCase!.case_id),
    enabled: !!selectedCase,
    staleTime: 60000,
  })
  const diag = diagQuery.data

  const rawQuery = useQuery({
    queryKey: ["raw_events", selectedCase?.case_id],
    queryFn: () => fetchCaseRawEvents(selectedCase!.case_id),
    enabled: !!selectedCase,
    staleTime: 60000,
  })
  const rawEvents = rawQuery.data?.events ?? []
  const shortName = (p?: string) => (p || "").split(/[\\/]/).pop() || "-"

  if (!selectedCase) {
    return (
      <div style={{
        flex: 1, display: "flex", alignItems: "center", justifyContent: "center",
        color: "var(--t3)", fontSize: 12, fontFamily: "var(--mono)",
        background: "var(--bg0)",
      }}>
        select a case from the queue
      </div>
    )
  }

  const treeData = treeQuery.data as unknown as ApiTreeData | undefined
  const tactics = [...new Set(selectedCase.tactics_seen || [])]
  const behaviors = behaviorsQuery.data || []
  // Honest archive state: some Windows cases were sanitized without their
  // behavior records (datasets/README.md). Say so instead of blank tabs.
  const archiveEmpty = selectedCase.behavior_count > 0 && behaviors.length === 0

  // Timeline dots positioned by actual timestamp delta, not array index.
  const tlBehaviors = behaviors.slice(0, 16)
  const timelineEmptyNote = archiveEmpty
    ? "The sanitized export for this case kept the summary but no behavior records (see datasets/README.md). The full written investigation lives in investigation-reports/."
    : null
  const times = tlBehaviors.map(b => new Date(b.timestamp).getTime())
  const minT = times.length > 0 ? Math.min(...times) : 0
  const maxT = times.length > 0 ? Math.max(...times) : 1
  const timeRange = maxT - minT || 1

  const tlEvents = tlBehaviors.map((b) => ({
    pct: Math.round(((new Date(b.timestamp).getTime() - minT) / timeRange) * 92) + 3,
    type: (b.tactic || "exec").toLowerCase().slice(0, 4),
    label: new Date(b.timestamp).toISOString().slice(11, 16),
    count: b.detection_score || 10,
  }))

  // Build behavior context object for CrossLayerTab
  const behaviorContext = targetBehavior ? {
    behavior_id: targetBehavior.behavior_id,
    description:  targetBehavior.description || "",
    image:        targetBehavior.image,
    command_line: targetBehavior.command_line,
    timestamp:    targetBehavior.timestamp || "",
    tactic:       targetBehavior.tactic,
  } : undefined

  // Detection logic helpers
  const CONF_COLOR: Record<string, string> = {
    high: "var(--red)",
    medium: "#c98a3a",
    low: "var(--t3)",
  }

  const CLASS_COLOR: Record<string, string> = {
    EXECUTION: "#4a8fc4",
    PERSISTENCE: "#c47a8a",
    DISCOVERY: "#7b6dd4",
    DEFENSE_EVASION: "#c98a3a",
    COLLECTION: "#5a9e6f",
    COMMAND_AND_CONTROL: "#e07b54",
  }

  return (
    <div style={{ flex: 1, display: "flex", flexDirection: "column", background: "var(--bg0)", overflow: "hidden" }}>

      {/* Case header */}
      <div style={{
        padding: "12px 16px", background: "var(--bg0)", borderBottom: "1px solid var(--ln)",
        display: "flex", alignItems: "center", gap: 14, flexShrink: 0,
      }}>
        <span style={{
          fontSize: 11, fontWeight: 700, letterSpacing: "normal", padding: "4px 9px",
          borderRadius: 3, background: "var(--red2)", color: "var(--red)",
          border: "1px solid var(--red3)", flexShrink: 0, whiteSpace: "nowrap",
        }}>
          {selectedCase.highest_severity}
        </span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "baseline", gap: 8, marginBottom: 3 }}>
            <span style={{ fontSize: 15, fontWeight: 700, color: "var(--t1)", letterSpacing: "-0.01em" }}>
              {selectedCase.case_id}
            </span>
            <span style={{ fontSize: 11, color: "var(--t3)", fontFamily: "var(--mono)" }}>
              {selectedCase.behavior_count} behaviors | {selectedCase.grouped_by.time_window || "window"}
            </span>
            {archiveEmpty && (
              <span title="The sanitized export kept the summary but no behavior records"
                style={{
                  padding: "1px 6px", borderRadius: 2, fontSize: 10, fontWeight: 700,
                  fontFamily: "var(--mono)", color: "var(--amb)",
                  border: "1px dashed var(--amb3)", letterSpacing: "normal",
                }}>PARTIAL ARCHIVE</span>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{ fontSize: 10, color: "var(--t2)", fontFamily: "var(--mono)" }}>
              risk <span style={{ color: "var(--t1)", fontWeight: 600 }}>{selectedCase.risk_score.toLocaleString()}</span>
            </span>
            <span style={{ color: "var(--t4)", fontSize: 10 }}>|</span>
            <span style={{ fontSize: 10, color: "var(--t2)", fontFamily: "var(--mono)" }}>
              {selectedCase.grouped_by.shared_host || "unknown host"}
            </span>
            <span style={{ color: "var(--t4)", fontSize: 10 }}>|</span>
            {(() => {
              const r = selectedCase.risk_score || 0
              const action = r >= 15000
                ? { label: "RECOMMENDED: ESCALATE TO TIER 2", col: "var(--red)", bg: "rgba(248,113,113,0.08)", bd: "rgba(248,113,113,0.4)" }
                : r >= 3000
                ? { label: "RECOMMENDED: CONTAIN, THEN TRIAGE", col: "var(--amb)", bg: "rgba(251,191,36,0.08)", bd: "rgba(251,191,36,0.4)" }
                : { label: "RECOMMENDED: DOCUMENT AND CLOSE", col: "var(--teal)", bg: "rgba(32,180,150,0.08)", bd: "rgba(32,180,150,0.4)" }
              return (
                <span style={{
                  fontSize: 11, fontWeight: 700, fontFamily: "var(--mono)",
                  color: action.col, border: "1px solid " + action.bd,
                  borderRadius: 3, padding: "1px 7px", background: action.bg,
                }}>{action.label}</span>
              )
            })()}
            <span style={{ color: "var(--t4)", fontSize: 10 }}>|</span>
            {selectedCase.osticket_ticket_id != null && (
              <>
                <a href={"http://localhost:8080/scp/tickets.php?a=search&query=" + selectedCase.osticket_ticket_id}
                   target="_blank" rel="noreferrer"
                   style={{
                     fontSize: 11, fontWeight: 700, fontFamily: "var(--mono)",
                     color: "var(--teal)", textDecoration: "none",
                     border: "1px solid var(--teal3, rgba(32,180,150,0.4))",
                     borderRadius: 3, padding: "1px 7px", background: "rgba(32,180,150,0.08)",
                   }}>
                  osTicket #{selectedCase.osticket_ticket_id} 
                </a>
                <span style={{ color: "var(--t4)", fontSize: 10 }}>|</span>
              </>
            )}
            <span style={{ display: "flex", gap: 4 }}>
              {tactics.slice(0, 4).map(t => {
                const key = (t as string).toLowerCase().slice(0, 4)
                const col = TACTIC_COLOR[key] || "var(--t3)"
                return (
                  <span key={t as string} style={{
                    fontSize: 10, fontWeight: 600, padding: "2px 7px", borderRadius: 10,
                    border: `1px solid ${col}55`, background: `${col}12`, color: col,
                    letterSpacing: "normal",
                  }}>{t as string}</span>
                )
              })}
            </span>
          </div>
        </div>
        <div style={{ display: "flex", gap: 8, flexShrink: 0, alignItems: "center" }}>
          <button
            onClick={assignToMe}
            disabled={assignBusy || (selectedCase.status || "").toUpperCase() === "CLOSED"}
            title={selectedCase.assignee
              ? "Case owner is " + selectedCase.assignee + ". Click to reassign to the analyst in the top bar."
              : "Take ownership of this case (assign it to the analyst in the top bar)."}
            style={{
              fontSize: 11, padding: "4px 10px", borderRadius: 3, cursor: "pointer",
              border: selectedCase.assignee ? "1px solid var(--teal3)" : "1px solid var(--amb3)",
              background: selectedCase.assignee ? "var(--teal2)" : "var(--amb2)",
              color: selectedCase.assignee ? "var(--teal)" : "var(--amb)",
              opacity: assignBusy ? 0.6 : 1,
            }}
          >
            {selectedCase.assignee
              ? "Owner: " + selectedCase.assignee + " (reassign)"
              : "Assign to me"}
          </button>
        </div>
      </div>

      {/* Data-source banner: why a tab may be empty */}
      {diag && (
        <div style={{
          padding: "6px 16px", flexShrink: 0, display: "flex", gap: 12, alignItems: "center",
          flexWrap: "wrap", fontSize: 11, fontFamily: "var(--mono)",
          background: diag.raw_telemetry.docs > 0 ? "rgba(32,180,150,0.06)" : "rgba(251,191,36,0.07)",
          borderBottom: "1px solid var(--ln)",
        }}>
          <span style={{
            fontWeight: 700, letterSpacing: "normal",
            color: diag.raw_telemetry.docs > 0 ? "var(--teal)" : "var(--amb)",
          }}>
            {(diag.data_origin || "unknown").toUpperCase()} DATA
          </span>
          <span style={{ color: "var(--t3)" }}>behaviours {diag.behaviours.count}</span>
          <span style={{ color: diag.raw_telemetry.docs > 0 ? "var(--t3)" : "var(--amb)" }}>
            raw events {diag.raw_telemetry.docs > 0 ? diag.raw_telemetry.docs : "none"}
          </span>
          <span style={{ color: "var(--t3)" }}>NDR {diag.network.docs}</span>
          {diag.notes.length > 0 && (
            <span style={{ color: "var(--t4)", flex: 1, minWidth: 220, textAlign: "right" }}
              title={diag.notes.join(" | ")}>
              {diag.notes[0]}
            </span>
          )}
        </div>
      )}

      {/* Left vertical panel rail + content */}
      <div style={{ flex: 1, display: "flex", overflow: "hidden", minHeight: 0 }}>

        {/* Vertical panel rail */}
        <div style={{
          width: 138, flexShrink: 0, background: "var(--bg1)",
          borderRight: "1px solid var(--ln)", padding: "8px 0",
          display: "flex", flexDirection: "column",
        }}>
          {TABS.map((tab, i) => (
            <div
              key={tab}
              onClick={() => setActiveTab(i)}
              style={{
                padding: "10px 12px", cursor: "pointer", display: "flex", gap: 8, alignItems: "center",
                fontSize: 10,
                color: activeTab === i ? "var(--amb)" : "var(--t3)",
                borderLeft: `2px solid ${activeTab === i ? "var(--amb)" : "transparent"}`,
                background: activeTab === i ? "var(--amb2)" : "transparent",
                letterSpacing: "normal",
                transition: "color 0.12s, background 0.12s",
              }}
              onMouseEnter={(e) => { if (activeTab !== i) (e.currentTarget as HTMLElement).style.color = "var(--t2)" }}
              onMouseLeave={(e) => { if (activeTab !== i) (e.currentTarget as HTMLElement).style.color = "var(--t3)" }}
            >
              <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: activeTab === i ? "var(--amb)" : "var(--t4)" }}>
                {String(i + 1).padStart(2, "0")}
              </span>
              {tab}
            </div>
          ))}
        </div>

        {/* Panel content */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", minWidth: 0 }}>

      {/* Tab content */}

      {/* Tab 0: Process tree */}
      {activeTab === 0 && (
        <ProcessTree key={treeData ? "real" : "empty"} treeData={treeData} behaviors={behaviors}
          note={behaviors.length === 0 ? diag?.notes[0] : undefined} />
      )}

      {/* Tab 1: Cross-layer - was tab 4, now tab 1 */}
      {activeTab === 1 && (
        <CrossLayerTab
          behaviorId={targetBehavior?.behavior_id || ""}
          behaviorTs={targetBehavior?.timestamp || ""}
          behavior={behaviorContext}
          note={diag && diag.network.docs === 0
            ? "No NDR telemetry was archived for this case, so network corroboration cannot be shown here. The written report in investigation-reports/ contains the network evidence."
            : undefined}
        />
      )}

      {/* Tab 2: Timeline - was tab 1, now tab 2 */}
      {activeTab === 2 && (
        <div style={{ flex: 1, padding: "16px 20px", overflow: "auto" }}>
          <div style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)", letterSpacing: "normal", textTransform: "none", marginBottom: 12 }}>
            behavior timeline | {behaviors.length} events
          </div>
          {timelineEmptyNote && (
            <div style={{
              fontSize: 10, color: "var(--amb)", fontFamily: "var(--mono)",
              lineHeight: 1.6, marginBottom: 12, padding: "6px 8px",
              border: "1px dashed var(--amb3)", borderRadius: 3,
            }}>{timelineEmptyNote}</div>
          )}
          {behaviors.slice(0, 30).map((b) => {
            const key = (b.tactic || "exec").toLowerCase().slice(0, 4)
            const col = TL_COLORS[key] || "#4a8fc4"
            return (
              <div key={b.behavior_id} style={{
                display: "flex", alignItems: "baseline", gap: 10, marginBottom: 6,
                padding: "5px 8px", borderRadius: 3, borderLeft: `2px solid ${col}44`,
              }}>
                <span style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)", flexShrink: 0 }}>
                  {new Date(b.timestamp).toISOString().slice(11, 19)}
                </span>
                <span style={{ fontSize: 11, padding: "1px 5px", borderRadius: 2, background: `${col}14`, color: col, flexShrink: 0 }}>
                  {b.tactic || "UNKNOWN"}
                </span>
                <span style={{ fontSize: 10, color: "var(--t2)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {b.description}
                </span>
              </div>
            )
          })}
        </div>
      )}

      {/* Tab 3: Detection logic - was tab 2, now tab 3 */}
      {activeTab === 3 && (() => {
        // Group behaviors by description (same profile firing multiple times)
        const grouped = behaviors.reduce((acc: Record<string, Behavior[]>, b) => {
          const key = b.description || "unknown"
          if (!acc[key]) acc[key] = []
          acc[key].push(b)
          return acc
        }, {})

        return (
          <div style={{ flex: 1, padding: "16px 20px", overflow: "auto" }}>
            {/* Header */}
            <div style={{
              fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)",
              letterSpacing: "normal", textTransform: "none", marginBottom: 12,
              display: "flex", gap: 10, alignItems: "center",
            }}>
              <span>detection logic | {behaviors.length} behaviors</span>
              <span style={{ color: "var(--t4)" }}>|</span>
              <span>{Object.keys(grouped).length} unique profiles</span>
            </div>

            {behaviors.length === 0 && (
              <div style={{ fontSize: 12, color: "var(--amb)", lineHeight: 1.6, marginBottom: 10 }}>
                {timelineEmptyNote || "No behaviour records are attached to this case."}
              </div>
            )}

            {Object.entries(grouped).map(([desc, hits]) => {
              const first = hits[0]
              const conf = (first.confidence || "unknown").toLowerCase()
              const bclass = (first.behavior_class || first.tactic || "UNKNOWN").toUpperCase()
              const confColor = CONF_COLOR[conf] || "var(--t3)"
              const classColor = CLASS_COLOR[bclass] || "var(--t3)"
              const technique = first.mitre_technique || ""
              // Backend ships fire_reasons (plain strings); detection_reasons
              // (weighted objects) only exist on older docs. Fall back so the
              // Detection logic tab is never empty.
              const reasons: DetectionReason[] =
                (first.detection_reasons && first.detection_reasons.length > 0)
                  ? first.detection_reasons
                  : (first.fire_reasons || []).map((s: string) => ({ weight: 0, reason: s }))

              return (
                <div key={desc} style={{
                  marginBottom: 10, padding: "10px 12px", background: "var(--bg2)",
                  borderRadius: 3, border: "1px solid var(--ln)",
                  borderLeft: `2px solid ${classColor}88`,
                }}>
                  {/* Header row */}
                  <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
                    {/* Hit count badge */}
                    {hits.length > 1 && (
                      <span style={{
                        fontSize: 11, fontFamily: "var(--mono)", padding: "1px 5px",
                        borderRadius: 2, background: "var(--bg3)", color: "var(--t2)",
                        border: "1px solid var(--ln)", flexShrink: 0,
                      }}>×{hits.length}</span>
                    )}
                    {/* behavior_class */}
                    <span style={{
                      fontSize: 11, padding: "1px 5px", borderRadius: 2,
                      background: `${classColor}14`, color: classColor,
                      border: `1px solid ${classColor}44`, flexShrink: 0,
                    }}>{bclass}</span>
                    {/* confidence */}
                    <span style={{
                      fontSize: 11, fontFamily: "var(--mono)", color: confColor, flexShrink: 0,
                    }}>{conf}</span>
                    {/* technique */}
                    {technique && (
                      <span style={{
                        fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)", flexShrink: 0,
                      }}>{technique}</span>
                    )}
                    {/* process name */}
                    {first.process_name && first.process_name !== "unknown" && (
                      <span style={{
                        fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)",
                        marginLeft: "auto", flexShrink: 0,
                      }}>{first.process_name}</span>
                    )}
                  </div>

                  {/* Description */}
                  <div style={{ fontSize: 11, color: "var(--t1)", lineHeight: 1.4 }}>
                    {desc}
                  </div>

                  {/* Detection reasons */}
                  {reasons.length > 0 && (
                    <div style={{ marginTop: 7, paddingTop: 7, borderTop: "1px solid var(--ln)" }}>
                      {reasons.map((r: DetectionReason, i: number) => (
                        <div key={i} style={{
                          fontSize: 11, color: "var(--t3)", display: "flex", gap: 6,
                          marginTop: i > 0 ? 3 : 0, fontFamily: "var(--mono)",
                        }}>
                          <span style={{ color: "var(--teal)", flexShrink: 0 }}>{r.weight ? `+${r.weight}` : "|"}</span>
                          <span>{r.reason}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Repeated hit timestamps */}
                  {hits.length > 1 && (
                    <div style={{
                      marginTop: 7, paddingTop: 7, borderTop: "1px solid var(--ln)",
                      display: "flex", flexWrap: "wrap", gap: 4,
                    }}>
                      {hits.map((h: Behavior, i: number) => (
                        <span key={i} style={{
                          fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)",
                          padding: "1px 4px", background: "var(--bg1)", borderRadius: 2,
                        }}>
                          {new Date(h.timestamp).toISOString().slice(11, 19)}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )
      })()}

      {/* Tab 4: Raw telemetry documents */}
      {activeTab === 4 && (
        <div style={{ flex: 1, padding: "16px 20px", overflow: "auto" }}>
          <div style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)", marginBottom: 10 }}>
            raw telemetry | {rawEvents.length} document(s) in this case window
          </div>
          {rawEvents.length === 0 ? (
            <div style={{ fontSize: 12, color: "var(--t3)", lineHeight: 1.7, maxWidth: 660 }}>
              {diag?.raw_telemetry.docs
                ? "No raw documents matched this case window."
                : "No raw telemetry was archived for this case. What exists is the behaviour records, the timeline and the written report in investigation-reports/."}
            </div>
          ) : (
            <>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, fontFamily: "var(--mono)" }}>
                <thead>
                  <tr style={{ background: "var(--bg3)", color: "var(--t3)", textAlign: "left" }}>
                    {["time", "code", "image", "command line", "parent", "target"].map(h => (
                      <th key={h} style={{ padding: "6px 8px", borderBottom: "1px solid var(--ln2)", fontWeight: 600 }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rawEvents.map(e => (
                    <tr key={e.id} style={{ borderBottom: "1px solid var(--ln)" }}>
                      <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>{String(e.timestamp || "").slice(11, 19)}</td>
                      <td style={{ padding: "6px 8px" }}>{e.event_code}</td>
                      <td style={{ padding: "6px 8px" }} title={e.image}>{shortName(e.image)}</td>
                      <td style={{ padding: "6px 8px", maxWidth: 380, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={e.command_line}>{e.command_line || "-"}</td>
                      <td style={{ padding: "6px 8px" }} title={e.parent_image}>{shortName(e.parent_image)}</td>
                      <td style={{ padding: "6px 8px", maxWidth: 240, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={e.target}>{e.target || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div style={{ marginTop: 8, fontSize: 11, color: "var(--t4)", lineHeight: 1.6 }}>
                Archived evidence. Timestamps come from the investigation report timelines.
                {rawEvents.some(e => e.synthetic_pid) ? " Process ids are synthesised for archived evidence and flagged in the documents." : ""}
              </div>
            </>
          )}
        </div>
      )}

      {/* Timeline strip - only on process tree tab (tab 0) */}
      {activeTab === 0 && (
        <div style={{
          height: 72, background: "var(--bg1)", borderTop: "1px solid var(--ln)",
          flexShrink: 0, padding: "7px 14px 0",
        }}>
          <div style={{
            fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)",
            letterSpacing: "normal", textTransform: "none", marginBottom: 5,
          }}>
            behavior timeline | {selectedCase.behavior_count} events
          </div>
          <div style={{ position: "relative", height: 36 }}>
            <div style={{ position: "absolute", bottom: 12, left: 0, right: 0, height: 1, background: "var(--ln2)" }} />
            {tlEvents.map((e, i) => {
              const col = TL_COLORS[e.type] || "#4a8fc4"
              const sz = Math.max(4, Math.min(9, Math.round(e.count / 4)))
              return (
                <div
                  key={i}
                  style={{ position: "absolute", bottom: 13, left: `${e.pct}%`, transform: "translateX(-50%)", cursor: "pointer" }}
                  title={`${e.type} | ${e.label}`}
                >
                  <div style={{ width: sz, height: sz, borderRadius: "50%", border: `1px solid ${col}`, background: `${col}22`, margin: "0 auto" }} />
                  <div style={{ width: 1, height: Math.max(4, e.count / 5), background: `${col}44`, margin: "1px auto" }} />
                  <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", textAlign: "center", whiteSpace: "nowrap" }}>{e.label}</div>
                </div>
              )
            })}
          </div>
        </div>
      )}

        </div>
      </div>

    </div>
  )
}
