import { useRef, useEffect, useCallback, useMemo } from "react"
import { useLynx } from "../LynxContext"
import type { Behavior } from "../types"
import { stubBehavior } from "../types"

// Shape from the actual API response
export interface ApiNode {
  id: string
  pid?: string | number | null
  name?: string
  full_path?: string
  cmd?: string
  ppid?: string
  ts?: string
  score?: number
  on_chain?: boolean
}

export interface ApiEdge {
  source: string
  target: string
}

export interface ApiTreeData {
  nodes: ApiNode[]
  edges: ApiEdge[]
  behavior_pid?: string
  root?: string
}

// Internal flat node for canvas rendering
interface FlatNode {
  idx: number       // canvas array index
  id: string        // original string id from API
  pid?: string | number | null
  label: string
  sub: string
  x: number
  y: number
  hot: boolean
  tier: "root" | "red" | "blue" | "disc"
}

interface Edge {
  a: number   // index into flatNodes
  b: number
  hot: boolean
}

const NODE_W = 148
const NODE_H = 32

const TIER_COLOR = {
  root: { fill: "#eef0f3", stroke: "#9aa1ab", text: "#1f2329" },
  red:  { fill: "#fdecea", stroke: "#b42318", text: "#912018" },
  blue: { fill: "#eaf1fd", stroke: "#1a56db", text: "#17409c" },
  disc: { fill: "#f0edfb", stroke: "#5b4bb7", text: "#44368f" },
}

// High-value process names that get elevated tier
const RED_PROCS = new Set(["powershell.exe","pwsh.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","regsvr32.exe","rundll32.exe","cmstp.exe","schtasks.exe","reg.exe","bash","sh","curl","wget","python","python3","ncat","nc"])
const DISC_PROCS = new Set(["whoami.exe","ipconfig.exe","netstat.exe","netsh.exe","wmic.exe","systeminfo.exe","hostname.exe","quser.exe","qwinsta.exe","net.exe","nbtstat.exe","arp.exe","nmap"])

function getTier(node: ApiNode): "root" | "red" | "blue" | "disc" {
  const name = (node.name || "").toLowerCase()
  if (RED_PROCS.has(name)) return "red"
  if (DISC_PROCS.has(name)) return "disc"
  return "root"
}

// buildGraph no longer falls back to demo nodes when data is empty.
// Returns null instead - the component renders a proper empty state.
// Demo nodes were silently misleading: analyst could not tell real from synthetic.
function buildGraph(data: ApiTreeData): { flatNodes: FlatNode[]; edges: Edge[] } | null {
  if (!data.nodes || data.nodes.length === 0) return null

  const byId = new Map<string, ApiNode>()
  data.nodes.forEach(n => byId.set(n.id, n))

  // Build parent and children maps from edges (source -> target)
  const childMap = new Map<string, string[]>()
  const parentMap = new Map<string, string>()
  ;(data.edges || []).forEach(e => {
    if (!byId.has(e.source) || !byId.has(e.target)) return
    if (!childMap.has(e.source)) childMap.set(e.source, [])
    childMap.get(e.source)!.push(e.target)
    parentMap.set(e.target, e.source)
  })

  // For each node count how many descendants it has
  const descCount = new Map<string, number>()
  function countDesc(id: string, depth: number): number {
    if (depth > 10) return 0
    const kids = childMap.get(id) || []
    const total = kids.length + kids.reduce((s, c) => s + countDesc(c, depth + 1), 0)
    descCount.set(id, total)
    return total
  }
  data.nodes.forEach(n => { if (!descCount.has(n.id)) countDesc(n.id, 0) })

  // Pick the start node: prefer the richest HOT (red/disc) subtree so the
  // tree leads with the attack processes instead of grey system noise.
  let startId = data.nodes[0].id
  let best = -1
  const tierScore = (t: string) => (t === "red" ? 3 : t === "disc" ? 2 : 1)
  data.nodes.forEach(n => {
    const c = (descCount.get(n.id) || 0) * tierScore(getTier(n))
    if (c > best) { best = c; startId = n.id }
  })
  // Fallback: richest subtree overall if nothing hot scored
  if (best <= 0) {
    data.nodes.forEach(n => {
      const c = descCount.get(n.id) || 0
      if (c > best) { best = c; startId = n.id }
    })
  }

  const flatNodes: FlatNode[] = []
  const edges: Edge[] = []
  let row = 0
  const visited = new Set<string>()

  function walk(id: string, depth: number, parentIdx: number | null, maxCh: number) {
    if (visited.has(id) || flatNodes.length >= 48) return
    visited.add(id)
    const node = byId.get(id)
    if (!node) return
    const myRow = row++
    const tier = getTier(node)
    const hot = tier === "red" || tier === "disc"
    const myIdx = flatNodes.length
    flatNodes.push({
      idx: myIdx,
      id: node.id,
      pid: node.pid,
      label: node.name || "unknown",
      // Linux nodes are linked by entity_id; show the real OS pid instead.
      sub: "pid " + (node.pid !== undefined && node.pid !== null ? String(node.pid) : node.id) +
        (node.cmd ? " | " + node.cmd.replace(/^["\s]*/g, "").slice(0, 20) : ""),
      x: 20 + depth * 190,
      y: 20 + myRow * 52,
      hot,
      tier,
    })
    if (parentIdx !== null) {
      const parent = flatNodes[parentIdx]
      edges.push({ a: parentIdx, b: myIdx, hot: hot && parent.hot })
    }
    // Sort children: hot ones first
    const kids = (childMap.get(id) || []).slice(0, maxCh)
    kids.sort((a, b) => {
      const na = byId.get(a), nb = byId.get(b)
      const ta = na ? getTier(na) : "root"
      const tb = nb ? getTier(nb) : "root"
      const score = (t: string) => t === "red" ? 2 : t === "disc" ? 1 : 0
      return score(tb) - score(ta)
    })
    kids.forEach(c => walk(c, depth + 1, myIdx, 5))
  }

  walk(startId, 0, null, 6)
  return { flatNodes, edges }
}

const LEGEND_ITEMS = [
  { color: "#e5534b",                label: "Execution / Shell" },
  { color: "#7b6dd4",                label: "Discovery" },
  { color: "#9aa1ab", label: "Other process" },
]

export default function ProcessTree({ treeData, behaviors = [], note }: { treeData?: ApiTreeData; behaviors?: Behavior[]; note?: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  const stateRef = useRef({
    scale: 1, panX: 20, panY: 20,
    dragging: false, lastX: 0, lastY: 0,
    hovered: -1, selected: -1,
  })
  const { setSelectedBehavior } = useLynx()

  // No demo fallback. If treeData is missing or empty, graph is null.
  const graph = useMemo(() => (treeData ? buildGraph(treeData) : null), [treeData])
  const flatNodes = useMemo(() => graph?.flatNodes ?? [], [graph])
  const edges = useMemo(() => graph?.edges ?? [], [graph])

  function wx(x: number) { return x * stateRef.current.scale + stateRef.current.panX }
  function wy(y: number) { return y * stateRef.current.scale + stateRef.current.panY }

  function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
    ctx.beginPath()
    ctx.moveTo(x+r,y); ctx.lineTo(x+w-r,y); ctx.arcTo(x+w,y,x+w,y+r,r)
    ctx.lineTo(x+w,y+h-r); ctx.arcTo(x+w,y+h,x+w-r,y+h,r)
    ctx.lineTo(x+r,y+h); ctx.arcTo(x,y+h,x,y+h-r,r)
    ctx.lineTo(x,y+r); ctx.arcTo(x,y,x+r,y,r)
    ctx.closePath(); ctx.fill(); ctx.stroke()
  }

  const draw = useCallback(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext("2d")!
    const s = stateRef.current
    ctx.clearRect(0, 0, canvas.width, canvas.height)

    const parentByChild = new Map<number, number>()
    edges.forEach(e => parentByChild.set(e.b, e.a))

    function getPath(nodeIdx: number): Set<number> {
      const path = new Set<number>()
      if (nodeIdx < 0) return path
      path.add(nodeIdx)
      let cur = nodeIdx
      while (parentByChild.has(cur)) {
        const next = parentByChild.get(cur)!
        if (path.has(next)) break
        path.add(next)
        cur = next
      }
      return path
    }

    const hotPath = getPath(s.hovered >= 0 ? s.hovered : s.selected)
    const hasActive = s.hovered >= 0 || s.selected >= 0

    edges.forEach(e => {
      const a = flatNodes[e.a]
      const b = flatNodes[e.b]
      if (!a || !b) return
      const ax = wx(a.x + NODE_W), ay = wy(a.y + NODE_H / 2)
      const bx = wx(b.x),          by = wy(b.y + NODE_H / 2)
      const cx = (ax + bx) / 2
      const inPath = hotPath.has(e.a) && hotPath.has(e.b)
      ctx.beginPath()
      ctx.moveTo(ax, ay)
      ctx.bezierCurveTo(cx, ay, cx, by, bx, by)
      ctx.strokeStyle = inPath
        ? (e.hot ? "#c97067" : "#7fb2a6")
        : "#c9ced6"
      ctx.lineWidth = inPath ? (e.hot ? 1.5 : 1) : 0.75
      ctx.stroke()
    })

    flatNodes.forEach(n => {
      const x = wx(n.x), y = wy(n.y)
      const w = NODE_W * s.scale
      const h = NODE_H * s.scale
      const tc = TIER_COLOR[n.tier]
      const isSel = n.idx === s.selected
      const isHov = n.idx === s.hovered
      const inPath = hotPath.has(n.idx)
      const alpha = !hasActive ? 1 : inPath ? 1 : 0.45

      ctx.globalAlpha = alpha
      if (n.hot && inPath && flatNodes.length <= 80) {
        ctx.shadowColor = "rgba(180,35,24,0.18)"
        ctx.shadowBlur = 12 * s.scale
      }
      ctx.fillStyle = tc.fill
      ctx.strokeStyle = isSel ? "#0f7b6c" : tc.stroke
      ctx.lineWidth = isSel || isHov ? 1.5 : 0.75
      roundRect(ctx, x, y, w, h, 3 * s.scale)
      ctx.shadowBlur = 0

      const fs = Math.max(9, 10 * s.scale)
      ctx.fillStyle = inPath ? tc.text : "#6b7280"
      ctx.font = `600 ${fs}px "JetBrains Mono",monospace`
      ctx.textBaseline = "top"
      ctx.fillText((n.label || "unknown").slice(0, 20), x + 8 * s.scale, y + 6 * s.scale)

      const fs2 = Math.max(7, 8.5 * s.scale)
      ctx.font = `${fs2}px "JetBrains Mono",monospace`
      ctx.fillStyle = "#5b6472"
      ctx.fillText((n.sub || "").slice(0, 26), x + 8 * s.scale, y + 18 * s.scale)
      ctx.globalAlpha = 1
    })
  }, [flatNodes, edges])

  // Coalesce mousemove/drag/wheel repaints into one frame.
  const rafRef = useRef<number | null>(null)
  const scheduleDraw = useCallback(() => {
    if (rafRef.current !== null) return
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null
      draw()
    })
  }, [draw])

  useEffect(() => {
    const canvas = canvasRef.current
    const wrap = wrapRef.current
    if (!canvas || !wrap) return

    function nodeAt(mx: number, my: number): number {
      const s = stateRef.current
      for (let i = flatNodes.length - 1; i >= 0; i--) {
        const n = flatNodes[i]
        const x = wx(n.x), y = wy(n.y)
        const w = NODE_W * s.scale, h = NODE_H * s.scale
        if (mx >= x && mx <= x+w && my >= y && my <= y+h) return n.idx
      }
      return -1
    }

    const resize = () => {
      canvas.width = wrap.clientWidth
      canvas.height = wrap.clientHeight
      draw()
    }
    resize()
    const ro = new ResizeObserver(resize)
    ro.observe(wrap)

    const onMove = (e: MouseEvent) => {
      const r = canvas.getBoundingClientRect()
      const mx = e.clientX - r.left, my = e.clientY - r.top
      const s = stateRef.current
      if (s.dragging) {
        s.panX += mx - s.lastX; s.panY += my - s.lastY
        s.lastX = mx; s.lastY = my
        scheduleDraw(); return
      }
      const id = nodeAt(mx, my)
      if (id !== s.hovered) {
        // Hover stays local to the canvas: it used to live in the global
        // context and re-render the whole console on every mouse move.
        s.hovered = id
        scheduleDraw()
      }
    }

    const onDown = (e: MouseEvent) => {
      const r = canvas.getBoundingClientRect()
      stateRef.current.dragging = true
      stateRef.current.lastX = e.clientX - r.left
      stateRef.current.lastY = e.clientY - r.top
    }

    const onUp = () => { stateRef.current.dragging = false }

    const onClick = (e: MouseEvent) => {
      const r = canvas.getBoundingClientRect()
      const id = nodeAt(e.clientX - r.left, e.clientY - r.top)
      const s = stateRef.current
      s.selected = id === s.selected ? -1 : id
      if (s.selected >= 0) {
        const n = flatNodes[s.selected]
        // Raw API node for this flat node - carries cmd/full_path/ts.
        const raw = (treeData?.nodes || []).find(x => x.id === n.id)
        const pidSource = raw && raw.pid !== undefined && raw.pid !== null ? raw.pid : n.id
        const parsedPid = parseInt(String(pidSource), 10)
        const nodePid = Number.isNaN(parsedPid) ? null : parsedPid
        // Try to match clicked node PID to a real behavior doc
        const matched = behaviors.find(b => {
          const bpid = b.pid ?? b.process_pid
          return nodePid !== null && bpid !== undefined && parseInt(String(bpid)) === nodePid
        }) || (() => {
          // Fallback: match by process name. Windows images use backslashes,
          // Linux images use forward slashes ("/usr/bin/bash") - split on
          // both, otherwise Linux nodes can never match a behavior doc.
          const label = n.label.toLowerCase()
          const candidates = behaviors.filter(b => {
            const bname = (b.image || b.process_name || "").toLowerCase().split(/[\\/]/).pop()
            return bname && bname === label
          })
          if (!candidates.length) return undefined
          // Prefer the behavior closest in time to the clicked node - the
          // first name match was often an unrelated startup shell (e.g. a
          // gnome-session bash instead of the attack bash at the node time).
          const ref = raw?.ts ? new Date(raw.ts).getTime() : NaN
          if (!isNaN(ref)) {
            candidates.sort((a, b) =>
              Math.abs(new Date(a.timestamp || 0).getTime() - ref) -
              Math.abs(new Date(b.timestamp || 0).getTime() - ref))
          }
          return candidates[0]
        })()
        if (matched) {
          setSelectedBehavior(matched)
        } else {
          // No behavior doc - build a stub that carries the raw node data
          // (full_path / cmd / ts live on the API node, not the flat node)
          // so the Intel panel can show the observed process details.
          setSelectedBehavior(stubBehavior({
            pid: nodePid ?? undefined,
            process_name: n.label,
            command_line: raw?.cmd || undefined,
            image: raw?.full_path || undefined,
            timestamp: raw?.ts || "",
          }))
        }
      } else {
        setSelectedBehavior(null)
      }
      draw()
    }

    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = canvas.getBoundingClientRect()
      const mx = e.clientX - r.left, my = e.clientY - r.top
      const f = e.deltaY < 0 ? 1.12 : 0.89
      const s = stateRef.current
      s.panX = mx - (mx - s.panX) * f
      s.panY = my - (my - s.panY) * f
      s.scale = Math.min(2.5, Math.max(0.3, s.scale * f))
      scheduleDraw()
    }

    canvas.addEventListener("mousemove", onMove)
    canvas.addEventListener("mousedown", onDown)
    canvas.addEventListener("click", onClick)
    canvas.addEventListener("wheel", onWheel, { passive: false })
    window.addEventListener("mouseup", onUp)

    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current)
      ro.disconnect()
      canvas.removeEventListener("mousemove", onMove)
      canvas.removeEventListener("mousedown", onDown)
      canvas.removeEventListener("click", onClick)
      canvas.removeEventListener("wheel", onWheel)
      window.removeEventListener("mouseup", onUp)
    }
  }, [draw, scheduleDraw, flatNodes, behaviors, treeData, setSelectedBehavior])

  const zoomTo = (f: number) => {
    const canvas = canvasRef.current
    if (!canvas) return
    const s = stateRef.current
    if (f === 0) { s.scale = 1; s.panX = 20; s.panY = 20 }
    else {
      const W = canvas.width / 2, H = canvas.height / 2
      s.panX = W - (W - s.panX) * f
      s.panY = H - (H - s.panY) * f
      s.scale = Math.min(2.5, Math.max(0.3, s.scale * f))
    }
    draw()
  }

  // Empty state - shown when no real process lineage exists.
  // This is the correct behaviour: tell the analyst there is no data,
  // rather than silently rendering synthetic nodes.
  if (!graph) {
    return (
      <div style={{
        flex: 1, display: "flex", flexDirection: "column",
        alignItems: "center", justifyContent: "center",
        color: "var(--t3)", fontFamily: "var(--mono)", gap: 6,
        background: "var(--bg0)",
      }}>
        <div style={{ fontSize: 12 }}>No process tree for this behavior.</div>
        <div style={{ fontSize: 11, color: "var(--t3)", maxWidth: 340, textAlign: "center", lineHeight: 1.6 }}>
          {note || "The raw events needed to rebuild the tree are not available for this case."}
        </div>
      </div>
    )
  }

  return (
    <div ref={wrapRef} style={{ flex: 1, position: "relative", overflow: "hidden", cursor: "crosshair" }}>
      <canvas ref={canvasRef} style={{ display: "block", width: "100%", height: "100%" }} />

      {/* Node tier legend */}
      <div style={{ position: "absolute", bottom: 28, left: 14, display: "flex", gap: 12, pointerEvents: "none" }}>
        {LEGEND_ITEMS.map(({ color, label }) => (
          <div key={label} style={{ display: "flex", alignItems: "center", gap: 5 }}>
            <div style={{
              width: 8, height: 8, borderRadius: 1,
              background: color, flexShrink: 0,
            }} />
            <span style={{
              fontSize: 9, fontFamily: "var(--mono)",
              color: "var(--t3)", letterSpacing: "0.04em",
            }}>{label}</span>
          </div>
        ))}
      </div>

      {/* Hint text */}
      <div style={{ position: "absolute", bottom: 8, left: 14, fontSize: 9, fontFamily: "var(--mono)", color: "var(--t3)", pointerEvents: "none" }}>
        Hover to trace. Click to pin. Scroll to zoom. Drag to pan.
      </div>

      {/* Zoom controls */}
      <div style={{ position: "absolute", bottom: 8, right: 8, display: "flex", gap: 3 }}>
        {(["+", "-", "o"] as string[]).map((lbl, i) => {
          const factors = [1.2, 0.83, 0]
          return (
            <div key={lbl} onClick={() => zoomTo(factors[i])} style={{
              width: 22, height: 22, background: "var(--bg2)", border: "1px solid var(--ln2)",
              borderRadius: 2, display: "flex", alignItems: "center", justifyContent: "center",
              cursor: "pointer", fontSize: 13, color: "var(--t2)", userSelect: "none",
            }}>{lbl}</div>
          )
        })}
      </div>
    </div>
  )
}
