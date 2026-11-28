import { useEffect, useMemo, useRef } from "react"
import { useQuery } from "@tanstack/react-query"
import { useLynx } from "../LynxContext"
// fetchNetworkContext now imported from api.ts - single source of truth.
import { fetchBriefing, fetchCaseBehaviors, fetchCases, fetchCaseSummary, fetchNetworkContext, fetchSimilarCases } from "../api"
import WorkflowPanel from "./WorkflowPanel"
import type { NetworkEvent, SuricataAlert } from "../types"

const TABS = ["Intel", "Entities", "Actions"]
const SEVERITY_WEIGHT: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }

interface BriefingData {
  briefing?: { summary: string; next_steps: string[]; escalate: boolean }
  summary?: string
  next_steps?: string[]
  escalate?: boolean
}

function caseAge(createdAt?: string): string {
  if (!createdAt) return "age unknown"
  const then = new Date(createdAt).getTime()
  if (isNaN(then)) return "age unknown"
  const diff = Date.now() - then
  const d = Math.floor(diff / 86400000)
  const h = Math.floor((diff % 86400000) / 3600000)
  const m = Math.floor((diff % 3600000) / 60000)
  if (d > 0) return `${d}d ${h}h open`
  if (h > 0) return `${h}h ${m}m open`
  return `${m}m open`
}

function BriefingPanel({ data }: { data: BriefingData | undefined }) {
  const b = data?.briefing || data
  const steps: string[] = Array.isArray(b?.next_steps) ? b.next_steps : []
  const { setActiveRailTab, setActiveView } = useLynx()
  const runStep = (i: number) => {
    if (i === 3) {
      // "Correlate" -> open the network context tab
      setActiveRailTab(1)
    } else if (i === 4) {
      // "Act" -> open the actions (the right rail stays, the closure states are here)
      setActiveRailTab(0)
    } else {
      // Validate / Scope / Context -> focus the investigation view
      setActiveView("investigation")
      setActiveRailTab(0)
    }
  }
  return (
    <>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
        <div>
          <div style={{ fontSize: 20, fontWeight: 700, fontFamily: "var(--mono)", color: b?.escalate ? "var(--red)" : "var(--amb)" }}>
            {b?.escalate ? "HIGH" : "MED"}
          </div>
          <div style={{ fontSize: 11, color: "var(--t3)", lineHeight: 1.4 }}>escalate<br />recommendation</div>
        </div>
      </div>
      <div style={{ fontSize: 11, color: "var(--t1)", fontWeight: 500, lineHeight: 1.5, marginBottom: 7 }}>
        {b?.summary}
      </div>
      <div style={{ fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal", color: "var(--t3)", textTransform: "none", marginBottom: 5 }}>
        Procedure steps - click to open the matching view
      </div>
      <div style={{ fontSize: 9, color: "var(--t3)", lineHeight: 1.5, marginBottom: 6 }}>
        Guidance only. No action is executed from this panel: containment,
        escalation and closure are separate human actions with an audit trail.
      </div>
      {steps.map((step: string, i: number) => (
        <button key={i} onClick={() => runStep(i)}
          title="Open the view for this procedure step"
          style={{
            display: "flex", gap: 6, marginBottom: 4, width: "100%", textAlign: "left",
            background: i === 0 ? "var(--bg4)" : "transparent", border: "1px solid var(--ln)",
            borderRadius: 4, padding: "6px 8px", cursor: "pointer",
            color: i === 0 ? "var(--t1)" : "var(--t2)", fontFamily: "inherit",
          }}>
          <span style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--teal)", flexShrink: 0, marginTop: 1 }}>0{i + 1}</span>
          <span style={{ fontSize: 10, lineHeight: 1.4 }}>{step}</span>
        </button>
      ))}
    </>
  )
}

export default function RightRail() {
  const { selectedCase, selectedBehavior, setSelectedBehavior, activeRailTab, setActiveRailTab, setSelectedCase, setActiveView, setHuntPivot } = useLynx()
  const scrollRef = useRef<HTMLDivElement>(null)

  // Jump to the top whenever the panel content changes (observed process ->
  // detection briefing, tab switch), otherwise the new content appears above
  // the current scroll position and looks like nothing happened.
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0
  }, [selectedBehavior?.behavior_id, selectedBehavior?.process_name, activeRailTab])

  const briefQuery = useQuery({
    queryKey: ["brief", selectedBehavior?.behavior_id],
    queryFn: () => fetchBriefing(selectedBehavior!.behavior_id),
    enabled: !!(selectedBehavior?.behavior_id) && selectedBehavior.behavior_id.length > 0 && activeRailTab === 0,
    staleTime: Infinity,
    retry: false,
  })

  const summaryQuery = useQuery({
    queryKey: ["summary", selectedCase?.case_id],
    queryFn: () => fetchCaseSummary(selectedCase!.case_id),
    enabled: !!selectedCase && !selectedBehavior && activeRailTab === 0,
    staleTime: Infinity,
  })

  const similarQuery = useQuery({
    queryKey: ["similar_cases", selectedBehavior?.behavior_id],
    queryFn: () => fetchSimilarCases(selectedBehavior!.behavior_id),
    enabled: !!(selectedBehavior?.behavior_id) && activeRailTab === 0,
    staleTime: 60000,
    retry: false,
  })

  const behaviorsQuery = useQuery({
    queryKey: ["behaviors", selectedCase?.case_id],
    queryFn: () => fetchCaseBehaviors(selectedCase!.case_id),
    enabled: !!selectedCase && (activeRailTab === 0 || activeRailTab === 1),
    staleTime: 30000,
  })
  const behaviors = useMemo(() => behaviorsQuery.data || [], [behaviorsQuery.data])

  const topBehaviors = useMemo(() => [...behaviors]
    .sort((a, b) =>
      (SEVERITY_WEIGHT[(b.severity || "").toUpperCase()] || 0) - (SEVERITY_WEIGHT[(a.severity || "").toUpperCase()] || 0) ||
      (b.priority_score || 0) - (a.priority_score || 0) ||
      new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    .slice(0, 4), [behaviors])

  const entities = useMemo(() => {
    const hosts = new Set<string>()
    const users = new Set<string>()
    const techs = new Set<string>()
    const processes = new Map<string, { count: number; behavior?: typeof behaviors[number] }>()
    for (const b of behaviors) {
      if (b.host) hosts.add(b.host)
      if (b.user) users.add(b.user)
      if (b.mitre_technique) techs.add(b.mitre_technique)
      const raw = b.image || b.process_name || ""
      const name = raw.split(/[\\/]/).pop() || ""
      const agentNoise = /^splunk|^btool|^elastic|^winlogbeat|^filebeat|^metricbeat/i.test(name)
      if (name && !agentNoise) {
        const cur = processes.get(name) || { count: 0, behavior: b }
        cur.count += 1
        processes.set(name, cur)
      }
    }
    return {
      hosts: [...hosts],
      users: [...users],
      techniques: [...techs],
      processes: [...processes.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, 8),
    }
  }, [behaviors])

  const huntHost = (host: string) => {
    setHuntPivot({ templateId: "HT-01", params: { host }, label: "Pivot: host " + host, sourceCase: selectedCase?.case_id })
    setActiveView("hunt")
  }

  const nearestBehavior = useMemo(() => {
    if (!selectedBehavior || selectedBehavior.behavior_id || !selectedBehavior.timestamp || behaviors.length === 0) return null
    const ref = new Date(selectedBehavior.timestamp).getTime()
    if (isNaN(ref)) return null
    let best: { behavior: typeof behaviors[number]; delta: number } | null = null
    for (const b of behaviors) {
      const t = new Date(b.timestamp || 0).getTime()
      if (isNaN(t)) continue
      const delta = Math.abs(t - ref)
      if (!best || delta < best.delta) best = { behavior: b, delta }
    }
    return best
  }, [selectedBehavior, behaviors])

  const networkQuery = useQuery({
    queryKey: ["network_context", selectedBehavior?.behavior_id],
    queryFn: () => fetchNetworkContext(selectedBehavior!.behavior_id),
    enabled: !!(selectedBehavior?.behavior_id) && activeRailTab === 1,
    staleTime: 60000,
    retry: false,
  })

  return (
    <div style={{
      width: 244, flexShrink: 0, background: "var(--bg1)",
      display: "flex", flexDirection: "column", overflow: "hidden",
      borderLeft: "1px solid var(--ln)",
    }}>
      <div style={{ display: "flex", borderBottom: "1px solid var(--ln)", flexShrink: 0 }}>
        {TABS.map((t, i) => (
          <div key={t} onClick={() => setActiveRailTab(i)} style={{
            flex: 1, fontSize: 11, fontFamily: "var(--mono)", letterSpacing: "normal",
            color: activeRailTab === i ? "var(--teal)" : "var(--t3)",
            textAlign: "center", padding: "7px 0", cursor: "pointer",
            borderBottom: `1.5px solid ${activeRailTab === i ? "var(--teal)" : "transparent"}`,
            textTransform: "none",
          }}>{t}</div>
        ))}
      </div>

      <div ref={scrollRef} style={{ flex: 1, overflowY: "auto", padding: "10px 12px" }}>

        {activeRailTab === 0 && (
          <>
            {selectedBehavior && !selectedBehavior.behavior_id && (
              <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)", marginTop: 8, lineHeight: 1.6 }}>
                <div style={{ color: "var(--t2)", marginBottom: 4 }}>{selectedBehavior.process_name} — observed process</div>
                <div style={{ marginBottom: 6 }}>
                  This process appeared in the telemetry window, but <b>no detection behaviour is attached to it</b>.
                  That is normal for system/ancestor processes (for example smss, services, VBoxService).
                  Only red / blue / purple nodes carry a detector behaviour.
                </div>
                <div>Its raw command line and timestamp are shown below.</div>
              </div>
            )}

            <div style={{ display: "flex", alignItems: "center", gap: 5, padding: "6px 8px", background: "var(--bg3)", borderRadius: 3, marginTop: 8 }}>
              <div style={{ width: 4, height: 4, borderRadius: "50%", background: selectedCase?.status === "OPEN" ? "var(--red)" : "var(--teal)" }} />
              <span style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)" }}>
                {selectedCase ? `${selectedCase.status.toUpperCase()} | risk ${selectedCase.risk_score.toLocaleString()} | ${caseAge(selectedCase.created_at)}` : "no case selected"}
              </span>
            </div>

            {selectedBehavior && selectedBehavior.behavior_id && briefQuery.data ? (
              <BriefingPanel data={briefQuery.data} />
            ) : selectedBehavior && selectedBehavior.behavior_id && briefQuery.isLoading ? (
              <div style={{ fontSize: 10, color: "var(--t3)", marginTop: 10 }}>Loading briefing...</div>
            ) : selectedBehavior && selectedBehavior.behavior_id && briefQuery.isError ? (
              <div style={{ marginTop: 10, padding: "6px 8px", background: "var(--bg3)", borderRadius: 3, border: "1px solid var(--ln)" }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal", color: "var(--t3)", textTransform: "none", marginBottom: 6 }}>Detection fields</div>
                {[
                  ["Detection", selectedBehavior.description || "unknown"],
                  ...(selectedBehavior.process_name ? [["Process", selectedBehavior.process_name]] : []),
                  ["Command line", selectedBehavior.command_line || "none"],
                  ["Tactic", selectedBehavior.tactic || "unknown"],
                  ["Severity", selectedBehavior.severity || "unknown"],
                  ["Host", selectedBehavior.host || (selectedCase?.grouped_by?.shared_host as string) || "unknown"],
                ].map(([k, v]) => (
                  <div key={k} style={{ display: "flex", gap: 8, marginBottom: 3 }}>
                    <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", width: 80, flexShrink: 0, textTransform: "none", letterSpacing: "normal" }}>{k}</span>
                    <span style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t1)", wordBreak: "break-all" }}>{String(v)}</span>
                  </div>
                ))}
                <div style={{ display: "flex", gap: 6, marginTop: 8, flexWrap: "wrap" }}>
                  {selectedBehavior.mitre_technique && (
                    <a href={"https://attack.mitre.org/techniques/" + selectedBehavior.mitre_technique}
                      target="_blank" rel="noreferrer" title="Open the technique in MITRE ATT&CK"
                      style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--teal)", textDecoration: "none",
                        border: "1px solid var(--ln)", borderRadius: 4, padding: "4px 8px", background: "var(--bg4)" }}>
                      MITRE {selectedBehavior.mitre_technique} 
                    </a>
                  )}
                  <a href="http://localhost:5601/app/discover" target="_blank" rel="noreferrer"
                    title="Open the raw telemetry in Kibana Discover"
                    style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t2)", textDecoration: "none",
                      border: "1px solid var(--ln)", borderRadius: 4, padding: "4px 8px", background: "var(--bg4)" }}>
                    Kibana raw events 
                  </a>
                </div>
              </div>
            ) : !selectedBehavior && selectedCase && summaryQuery.data ? (
              <>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal", color: "var(--t3)", textTransform: "none", marginBottom: 6 }}>
                  Case summary
                </div>
                <div style={{ fontSize: 11, color: "var(--t1)", lineHeight: 1.55, borderLeft: "2px solid var(--teal3)", paddingLeft: 8 }}>
                  {summaryQuery.data}
                </div>
                <div style={{ marginTop: 10, fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)" }}>
                  Click a process node, or open a behaviour below.
                </div>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", margin: "10px 0 5px" }}>
                  Top behaviours
                </div>
                {topBehaviors.map(b => (
                  <button key={b.behavior_id} onClick={() => setSelectedBehavior(b)}
                    title="Open the briefing for this behaviour"
                    style={{ display: "block", width: "100%", textAlign: "left", marginBottom: 4, padding: "5px 7px",
                      background: "var(--bg3)", border: "1px solid var(--ln)", borderRadius: 3, cursor: "pointer" }}>
                    <span style={{ fontSize: 10, color: (SEVERITY_WEIGHT[(b.severity || "").toUpperCase()] || 0) >= 3 ? "var(--red)" : "var(--t3)", fontFamily: "var(--mono)" }}>
                      {b.severity || "?"}
                    </span>
                    <span style={{ fontSize: 11, color: "var(--t1)", marginLeft: 6 }}>{b.description || b.profile}</span>
                    <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)", marginTop: 2 }}>
                      {(b.image || b.process_name || "").split(/[\\/]/).pop()} | {b.host}
                    </div>
                  </button>
                ))}
              </>
            ) : selectedBehavior ? (
              // Stub node (no behavior record matched) - show the raw
              // process data observed in the telemetry window instead of
              // leaving the panel empty.
              <div style={{ marginTop: 10, padding: "6px 8px", background: "var(--bg3)", borderRadius: 3, border: "1px solid var(--ln)" }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal", color: "var(--t3)", textTransform: "none", marginBottom: 6 }}>Raw process</div>
                {[
                  ["Process", selectedBehavior.process_name || "unknown"],
                  ["Path", selectedBehavior.image || "unknown"],
                  ["Command line", selectedBehavior.command_line || "none"],
                  ...(selectedBehavior.timestamp ? [["Observed", selectedBehavior.timestamp]] : []),
                ].map(([k, v]) => (
                  <div key={k} style={{ display: "flex", gap: 8, marginBottom: 3 }}>
                    <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", width: 80, flexShrink: 0, textTransform: "none", letterSpacing: "normal" }}>{k}</span>
                    <span style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t1)", wordBreak: "break-all" }}>{String(v)}</span>
                  </div>
                ))}
                {nearestBehavior && (
                  <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", marginTop: 10, marginBottom: 4 }}>
                    Closest detected behaviour in this case
                  </div>
                )}
                {nearestBehavior && (
                  <button
                    onClick={() => setSelectedBehavior(nearestBehavior.behavior)}
                    title="Open the closest detected behaviour in time"
                    style={{
                      marginTop: 8, width: "100%", textAlign: "left", padding: "5px 7px",
                      background: "var(--bg3)", border: "1px solid var(--teal3)", borderRadius: 3,
                      cursor: "pointer", fontSize: 11, color: "var(--teal)",
                    }}>
                    Open nearest detection: {nearestBehavior.behavior.profile || nearestBehavior.behavior.description}
                    {" (" + Math.round(nearestBehavior.delta / 1000) + "s away) → opens its briefing above"}
                  </button>
                )}
              </div>
            ) : (
              <div style={{ fontSize: 10, color: "var(--t3)", marginTop: 10 }}>
                {selectedCase ? "Loading..." : "Select a case from the queue to begin."}
              </div>
            )}
          </>
        )}

        {activeRailTab === 1 && selectedCase && (
          <>
            <div style={{ fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal", color: "var(--t3)", textTransform: "none", marginBottom: 6 }}>
              Entities
            </div>

            {/* Static entity rows - arrows removed. These rows are informational,
                not interactive. The arrow implied clickability that did not exist. */}
            {[
              ["", selectedCase.case_id, "case"],
              ...(selectedCase.osticket_ticket_id != null
                ? ([["", `ticket #${selectedCase.osticket_ticket_id}`, "osTicket"]] as [string, string, string][])
                : []),
              ["", `${selectedCase.behavior_count} behaviors`, "count"],
              ["", `risk ${selectedCase.risk_score.toLocaleString()}`, "score"],
              ["", selectedCase.grouped_by.shared_host || "unknown host", "host"],
            ].map(([icon, val, type]) => (
              <div
                key={String(type)}
                style={{
                  display: "flex", alignItems: "center", gap: 6, padding: "5px 7px",
                  borderRadius: 3, marginBottom: 2,
                  border: "1px solid transparent",
                }}
              >
                <span style={{ fontSize: 11, color: "var(--t3)" }}>{icon}</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t2)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{val}</div>
                  <div style={{ fontSize: 10, color: "var(--t3)" }}>{type}</div>
                </div>
              </div>
            ))}

            {/* Similar cases - pattern recognition for the L1 */}
            {selectedBehavior?.behavior_id && similarQuery.data?.similar && similarQuery.data.similar.length > 0 && (
              <div style={{ marginTop: 10, padding: "6px 8px", background: "var(--bg3)", borderRadius: 3, border: "1px solid var(--ln)" }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal", color: "var(--teal)", textTransform: "none", marginBottom: 5 }}>
                  Similar cases - same technique before
                </div>
                {similarQuery.data.similar.map((s: { case_id: string; count: number; last_seen: string }) => (
                  <button key={s.case_id}
                    onClick={async () => {
                      try {
                        const all = await fetchCases()
                        const c = all.find((x: { case_id: string }) => x.case_id === s.case_id)
                        if (c) setSelectedCase(c)
                      } catch { /* keep the panel quiet */ }
                    }}
                    title="Open this past case"
                    style={{
                      display: "flex", justifyContent: "space-between", gap: 8, width: "100%",
                      background: "transparent", border: "none", cursor: "pointer",
                      padding: "4px 2px", textAlign: "left", fontFamily: "inherit",
                    }}>
                    <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t2)" }}>{s.case_id}</span>
                    <span style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)" }}>{s.count} behaviors</span>
                  </button>
                ))}
              </div>
            )}

            {/* Hint shown when no behavior is selected.
                Guides analyst to click a process node to load network context. */}
            {!selectedBehavior?.behavior_id && (
              <div style={{
                marginTop: 10, fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)",
                lineHeight: 1.5, padding: "6px 8px", background: "var(--bg3)", borderRadius: 3,
              }}>
                Pick a process below or a node in the tree to load network context.
              </div>
            )}

            {entities.processes.length > 0 && (
              <div style={{ marginTop: 10 }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", marginBottom: 4 }}>Processes</div>
                {entities.processes.map(([name, info]) => (
                  <button key={name} onClick={() => info.behavior && setSelectedBehavior(info.behavior)}
                    title="Pin this process and load its network context"
                    style={{ display: "flex", justifyContent: "space-between", gap: 6, width: "100%", textAlign: "left",
                      marginBottom: 3, padding: "3px 6px", background: "var(--bg3)", border: "1px solid var(--ln)",
                      borderRadius: 2, cursor: "pointer" }}>
                    <span style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{name}</span>
                    <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)" }}>{info.count}</span>
                  </button>
                ))}
              </div>
            )}

            {entities.hosts.length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", marginBottom: 4 }}>Hosts</div>
                {entities.hosts.map(host => (
                  <div key={host} style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 3 }}>
                    <span style={{ flex: 1, fontSize: 11, fontFamily: "var(--mono)", color: "var(--t1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{host}</span>
                    <button onClick={() => huntHost(host)} title="Hunt this host"
                      style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--teal)", background: "transparent",
                        border: "1px solid var(--teal3)", borderRadius: 2, padding: "1px 6px", cursor: "pointer" }}>hunt</button>
                  </div>
                ))}
              </div>
            )}

            {entities.users.length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", marginBottom: 4 }}>Users</div>
                {entities.users.map(u => (
                  <div key={u} style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t1)", marginBottom: 2 }}>{u}</div>
                ))}
              </div>
            )}

            {entities.techniques.length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", marginBottom: 4 }}>MITRE</div>
                <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                  {entities.techniques.slice(0, 8).map(t => (
                    <a key={t} href={"https://attack.mitre.org/techniques/" + t.replace(".", "/")} target="_blank" rel="noreferrer"
                      style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--teal)", textDecoration: "none",
                        border: "1px solid var(--teal3)", borderRadius: 2, padding: "1px 5px" }}>{t}</a>
                  ))}
                </div>
              </div>
            )}

            {/* Network context section - shown when behavior selected */}
            {selectedBehavior?.behavior_id && (() => {
              const nd = networkQuery.data
              if (networkQuery.isLoading) return (
                <div style={{ marginTop: 10, fontSize: 11, fontFamily: "var(--mono)", color: "var(--t3)" }}>
                  Loading network context...
                </div>
              )
              if (networkQuery.isError) return (
                <div style={{ marginTop: 10, padding: "6px 8px", background: "var(--bg3)", borderRadius: 3, border: "1px solid var(--ln)" }}>
                  <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", textTransform: "none", letterSpacing: "normal", marginBottom: 3 }}>
                    Network | no context
                  </div>
                  <div style={{ fontSize: 11, color: "var(--t3)" }}>No network telemetry for this process.</div>
                </div>
              )
              if (!nd?.has_network_data) return (
                <div style={{ marginTop: 10, padding: "6px 8px", background: "var(--bg3)", borderRadius: 3, border: "1px solid var(--ln)" }}>
                  <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)", textTransform: "none", letterSpacing: "normal", marginBottom: 3 }}>
                    Network | no corroboration
                  </div>
                  <div style={{ fontSize: 11, color: "var(--t3)" }}>No Suricata events in ±15min window.</div>
                </div>
              )
              const events = nd.network_events || []
              const alerts = nd.alerts || []
              const uniqueIps: string[] = nd.summary?.unique_ips || []
              return (
                <div style={{ marginTop: 10 }}>
                  <div style={{ height: 1, background: "var(--ln2)", marginBottom: 8 }} />
                  <div style={{ fontSize: 10, fontFamily: "var(--mono)", letterSpacing: "normal", color: "var(--teal)", textTransform: "none", marginBottom: 6 }}>
                    Network | {nd.summary?.returned} suricata events
                  </div>

                  {/* Destination IPs */}
                  {uniqueIps.length > 0 && (
                    <div style={{ marginBottom: 8 }}>
                      <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)", marginBottom: 4 }}>DEST IPs</div>
                      {uniqueIps.map((ip: string) => (
                        <div key={ip} style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--t2)", padding: "2px 6px", background: "var(--bg3)", borderRadius: 2, marginBottom: 2 }}>
                          {ip}
                        </div>
                      ))}
                    </div>
                  )}

                  {/* HTTP/fileinfo events */}
                  {events.length > 0 && (
                    <div style={{ marginBottom: 8 }}>
                      <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)", marginBottom: 4 }}>HTTP FLOWS ({events.length})</div>
                      {events.slice(0, 4).map((e: NetworkEvent, i: number) => (
                        <div key={i} style={{ marginBottom: 4, padding: "4px 6px", background: "var(--bg3)", borderRadius: 2, border: "1px solid var(--ln)" }}>
                          <div style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--teal)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {e.dest_ip}:{e.dest_port}
                          </div>
                          {e.url && (
                            <div style={{ fontSize: 10, color: "var(--t3)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {e.url}
                            </div>
                          )}
                          <div style={{ fontSize: 10, color: "var(--t4)", fontFamily: "var(--mono)" }}>
                            {new Date(e.timestamp).toISOString().slice(11, 19)}
                          </div>
                        </div>
                      ))}
                      {events.length > 4 && (
                        <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)" }}>+{events.length - 4} more</div>
                      )}
                    </div>
                  )}

                  {/* Suricata alerts */}
                  {alerts.length > 0 && (
                    <div>
                      <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)", marginBottom: 4 }}>ALERTS ({alerts.length})</div>
                      {alerts.slice(0, 3).map((a: SuricataAlert, i: number) => (
                        <div key={i} style={{ marginBottom: 4, padding: "4px 6px", background: "var(--red2)", borderRadius: 2, border: "1px solid var(--red3)" }}>
                          <div style={{ fontSize: 11, color: "var(--red)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {a.signature}
                          </div>
                          <div style={{ fontSize: 10, color: "var(--t3)", fontFamily: "var(--mono)" }}>
                            sid:{a.signature_id} | sev:{a.severity}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )
            })()}
          </>
        )}

        {activeRailTab === 2 && selectedCase && (
          <WorkflowPanel selectedCase={selectedCase} />
        )}

        {activeRailTab === 2 && !selectedCase && (
          <div style={{ fontSize: 10, color: "var(--t3)", marginTop: 10 }}>Select a case first.</div>
        )}

        {activeRailTab === 1 && !selectedCase && (
          <div style={{ fontSize: 10, color: "var(--t3)", marginTop: 10 }}>Select a case first.</div>
        )}

      </div>
    </div>
  )
}
