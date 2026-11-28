import { useRef, useEffect, useCallback, useMemo, useState } from "react"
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

// Internal flat node for canvas rendering. Layout is standard EDR style:
// root at the top, children below the parent, expandable subtrees.
interface FlatNode {
  idx: number
  id: string
  pid?: string | number | null
  label: string
  sub: string
  x: number        // left
  y: number        // top
  hot: boolean
  tier: "root" | "red" | "blue" | "disc"
  children: number // total children (for the expand indicator)
  collapsed: boolean
}

interface Edge { a: number; b: number; hot: boolean }

const NODE_W = 190
const NODE_H = 52
const LEVEL_H = 104
const LEAF_GAP = 212
const MAX_NODES = 60
const EMPTY_COLLAPSED = new Set<string>()

const TIER_COLOR = {
  root: { fill: "#eef0f3", stroke: "#9aa1ab", text: "#1f2329" },
  red:  { fill: "#fdecea", stroke: "#b42318", text: "#912018" },
  blue: { fill: "#eaf1fd", stroke: "#1a56db", text: "#17409c" },
  disc: { fill: "#f0edfb", stroke: "#5b4bb7", text: "#44368f" },
}

const RED_PROCS = new Set(["powershell.exe","pwsh.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","regsvr32.exe","rundll32.exe","cmstp.exe","schtasks.exe","reg.exe","bash","sh","curl","wget","python","python3","ncat","nc"])
const DISC_PROCS = new Set(["whoami.exe","ipconfig.exe","netstat.exe","netsh.exe","wmic.exe","systeminfo.exe","hostname.exe","quser.exe","qwinsta.exe","net.exe","nbtstat.exe","arp.exe","nmap"])

function getTier(node: ApiNode): "root" | "red" | "blue" | "disc" {
  const name = (node.name || "").toLowerCase()
  if (RED_PROCS.has(name)) return "red"
  if (DISC_PROCS.has(name)) return "disc"
  return "root"
}

const BOOT_NOISE = new Set(["smss.exe","wininit.exe","services.exe","svchost.exe",
  "systemd","init","cron","sshd","agetty","login"])

// Layout the tree top-down. Children are placed under the parent, the parent is
// centred over them (classic process-tree layout used by EDR consoles).
function buildGraph(data: ApiTreeData, collapsedIds: Set<string>): { flatNodes: FlatNode[]; edges: Edge[] } | null {
  if (!data.nodes || data.nodes.length === 0) return null

  const byId = new Map<string, ApiNode>()
  data.nodes.forEach(n => byId.set(n.id, n))

  const childMap = new Map<string, string[]>()
  const parentMap = new Map<string, string>()
  ;(data.edges || []).forEach(e => {
    if (!byId.has(e.source) || !byId.has(e.target)) return
    if (!childMap.has(e.source)) childMap.set(e.source, [])
    childMap.get(e.source)!.push(e.target)
    parentMap.set(e.target, e.source)
  })

  // richest branch of hot processes
  const hotDesc = new Map<string, number>()
  function countHot(id: string, depth: number): number {
    if (depth > 12) return 0
    const tier = getTier(byId.get(id) || { id })
    const self = tier === "red" || tier === "disc" ? 1 : 0
    const total = self + (childMap.get(id) || []).reduce((sum, c) => sum + countHot(c, depth + 1), 0)
    hotDesc.set(id, total)
    return total
  }
  data.nodes.forEach(n => { if (!hotDesc.has(n.id)) countHot(n.id, 0) })

  const descCount = new Map<string, number>()
  function countDesc(id: string, depth: number): number {
    if (depth > 12) return 0
    const kids = childMap.get(id) || []
    const total = kids.length + kids.reduce((s, c) => s + countDesc(c, depth + 1), 0)
    descCount.set(id, total)
    return total
  }
  data.nodes.forEach(n => { if (!descCount.has(n.id)) countDesc(n.id, 0) })

  let startId = data.nodes[0].id
  let best = -1
  data.nodes.forEach(n => {
    const score = (hotDesc.get(n.id) || 0) * 100 + (descCount.get(n.id) || 0)
    if (score > best) { best = score; startId = n.id }
  })
  // Climb to the anchor that started the attack chain, stop at Windows boot noise.
  for (let i = 0; i < 3; i++) {
    const parent = parentMap.get(startId)
    const pnode = parent ? byId.get(parent) : undefined
    if (!parent || !pnode) break
    if (BOOT_NOISE.has((pnode.name || "").toLowerCase())) break
    startId = parent
  }

  const flatNodes: FlatNode[] = []
  const edges: Edge[] = []
  const idToIdx = new Map<string, number>()
  let cursorX = 20

  function place(id: string, depth: number): number {
    const node = byId.get(id)
    if (!node || flatNodes.length >= MAX_NODES) return cursorX

    const collapsible = !collapsedIds.has(id)
    const kids = (childMap.get(id) || []).filter(k => byId.has(k))
    const shownKids = collapsible ? kids : []
    const y = 20 + depth * LEVEL_H

    let x: number
    if (shownKids.length === 0) {
      x = cursorX
      cursorX += LEAF_GAP
    } else {
      const childXs: number[] = []
      let budget = MAX_NODES - flatNodes.length
      for (const k of shownKids) {
        if (budget-- <= 0) break
        childXs.push(place(k, depth + 1))
      }
      x = (Math.min(...childXs) + Math.max(...childXs)) / 2
    }

    const idx = flatNodes.length
    idToIdx.set(id, idx)
    const tier = getTier(node)
    flatNodes.push({
      idx,
      id,
      pid: node.pid,
      label: node.name || "unknown",
      sub: "pid " + (node.pid !== undefined && node.pid !== null ? String(node.pid) : node.id) +
        (node.cmd ? " | " + node.cmd.replace(/^["\s]*/g, "").slice(0, 26) : ""),
      x, y,
      hot: tier === "red" || tier === "disc",
      tier,
      children: kids.length,
      collapsed: kids.length > 0 && !collapsible,
    })
    return x
  }

  function link(id: string) {
    const parentIdx = idToIdx.get(id)
    if (parentIdx === undefined) return
    const node = flatNodes[parentIdx]
    if (node.collapsed) return
    for (const k of childMap.get(id) || []) {
      const ci = idToIdx.get(k)
      if (ci === undefined) continue
      edges.push({ a: parentIdx, b: ci, hot: flatNodes[parentIdx].hot && flatNodes[ci].hot })
      link(k)
    }
  }

  place(startId, 0)
  link(startId)

  return { flatNodes, edges }
}

// Initial view: collapse every branch except the chain from the root to the
// hottest attack process. The analyst expands what is interesting, the same way
// EDR consoles open a process tree.
function initialCollapsedIds(data: ApiTreeData): Set<string> {
  const byId = new Map<string, ApiNode>()
  data.nodes.forEach(n => byId.set(n.id, n))
  const childMap = new Map<string, string[]>()
  const parentMap = new Map<string, string>()
  ;(data.edges || []).forEach(e => {
    if (!byId.has(e.source) || !byId.has(e.target)) return
    if (!childMap.has(e.source)) childMap.set(e.source, [])
    childMap.get(e.source)!.push(e.target)
    parentMap.set(e.target, e.source)
  })
  const hotDesc = new Map<string, number>()
  function countHot(id: string, depth: number): number {
    if (depth > 12) return 0
    const tier = getTier(byId.get(id) || { id })
    const self = tier === "red" || tier === "disc" ? 1 : 0
    const total = self + (childMap.get(id) || []).reduce((sum, c) => sum + countHot(c, depth + 1), 0)
    hotDesc.set(id, total)
    return total
  }
  data.nodes.forEach(n => { if (!hotDesc.has(n.id)) countHot(n.id, 0) })

  let focus = data.nodes[0].id
  let best = -1
  data.nodes.forEach(n => {
    const score = (hotDesc.get(n.id) || 0) * 100 + (childMap.get(n.id) || []).length
    if (score > best) { best = score; focus = n.id }
  })
  const path = new Set<string>()
  let cur: string | undefined = focus
  for (let i = 0; i < 24 && cur; i++) {
    path.add(cur)
    cur = parentMap.get(cur)
  }
  const collapsed = new Set<string>()
  for (const n of data.nodes) {
    if ((childMap.get(n.id) || []).length > 0 && !path.has(n.id)) collapsed.add(n.id)
  }
  return collapsed
}

export default function ProcessTree({ treeData, behaviors = [], note }: { treeData?: ApiTreeData; behaviors?: Behavior[]; note?: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  const hoverRef = useRef<HTMLDivElement>(null)
  const stateRef = useRef({ scale: 1, panX: 16, panY: 16, dragging: false, lastX: 0, lastY: 0, hovered: -1, selected: -1 })
  const { setSelectedBehavior } = useLynx()

  const treeKey = treeData ? (treeData.nodes[0]?.id || "") + ":" + treeData.nodes.length : ""
  // Collapse state is keyed by tree, so a different tree starts fully expanded
  // without a setState-in-effect.
  const [collapseState, setCollapseState] = useState<{ key: string; ids: Set<string> }>({ key: "", ids: EMPTY_COLLAPSED })
  const initialCollapsed = useMemo(
    () => (treeData ? initialCollapsedIds(treeData) : EMPTY_COLLAPSED),
    [treeData]
  )
  const collapsedIds = collapseState.key === treeKey ? collapseState.ids : initialCollapsed

  const graph = useMemo(() => (treeData ? buildGraph(treeData, collapsedIds) : null), [treeData, collapsedIds])
  const flatNodes = useMemo(() => graph?.flatNodes ?? [], [graph])
  const edges = useMemo(() => graph?.edges ?? [], [graph])

  const wx = (x: number) => x * stateRef.current.scale + stateRef.current.panX
  const wy = (y: number) => y * stateRef.current.scale + stateRef.current.panY

  function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
    ctx.beginPath()
    ctx.moveTo(x + r, y); ctx.lineTo(x + w - r, y); ctx.arcTo(x + w, y, x + w, y + r, r)
    ctx.lineTo(x + w, y + h - r); ctx.arcTo(x + w, y + h, x + w - r, y + h, r)
    ctx.lineTo(x + r, y + h); ctx.arcTo(x, y + h, x, y + h - r, r)
    ctx.lineTo(x, y + r); ctx.arcTo(x, y, x + r, y, r)
    ctx.closePath(); ctx.fill(); ctx.stroke()
  }

  const draw = useCallback(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext("2d")!
    const s = stateRef.current
    ctx.clearRect(0, 0, canvas.width, canvas.height)

    const parentOf = new Map<number, number>()
    edges.forEach(e => parentOf.set(e.b, e.a))
    function getPath(idx: number): Set<number> {
      const path = new Set<number>()
      if (idx < 0) return path
      let cur = idx
      for (let i = 0; i < 40; i++) {
        path.add(cur)
        const p = parentOf.get(cur)
        if (p === undefined || path.has(p)) break
        cur = p
      }
      return path
    }
    const hotPath = getPath(s.hovered >= 0 ? s.hovered : s.selected)
    const hasActive = s.hovered >= 0 || s.selected >= 0

    // edges: elbow from parent bottom to child top
    edges.forEach(e => {
      const a = flatNodes[e.a], b = flatNodes[e.b]
      if (!a || !b) return
      const ax = wx(a.x + NODE_W / 2), ay = wy(a.y + NODE_H)
      const bx = wx(b.x + NODE_W / 2), by = wy(b.y)
      const midY = (ay + by) / 2
      const inPath = hotPath.has(e.a) && hotPath.has(e.b)
      ctx.beginPath()
      ctx.moveTo(ax, ay)
      ctx.lineTo(ax, midY)
      ctx.lineTo(bx, midY)
      ctx.lineTo(bx, by)
      ctx.strokeStyle = inPath ? (e.hot ? "#c97067" : "#7fb2a6") : "#c9ced6"
      ctx.lineWidth = inPath ? 1.6 : 1
      ctx.stroke()
    })

    const fitText = (text: string, maxW: number): string => {
      if (ctx.measureText(text).width <= maxW) return text
      let t = text
      while (t.length > 0 && ctx.measureText(t + "\u2026").width > maxW) t = t.slice(0, -1)
      return t.length ? t + "\u2026" : ""
    }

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
      ctx.fillStyle = isSel ? "#e7f5f0" : tc.fill
      ctx.strokeStyle = isSel ? "#0f7b6c" : isHov ? tc.stroke : tc.stroke
      ctx.lineWidth = isSel || isHov ? 1.8 : 1
      roundRect(ctx, x, y, w, h, 4 * s.scale)

      // clip text to the card so nothing can spill outside it
      ctx.save()
      ctx.beginPath()
      ctx.rect(x + 3, y + 3, w - 6, h - 6)
      ctx.clip()

      const pad = 8 * s.scale
      const chevronRoom = n.children > 0 ? 26 * s.scale : 0
      const maxW = w - pad - chevronRoom - 4 * s.scale

      const fs = Math.max(10, 11 * s.scale)
      ctx.fillStyle = inPath ? tc.text : "#4a5260"
      ctx.font = "600 " + fs + "px system-ui, sans-serif"
      ctx.textBaseline = "top"
      ctx.fillText(fitText(n.label, maxW), x + pad, y + 7 * s.scale)

      const fs2 = Math.max(8, 9 * s.scale)
      ctx.fillStyle = "#6b7280"
      ctx.font = fs2 + "px ui-monospace, Menlo, monospace"
      ctx.fillText(fitText(n.sub, maxW), x + pad, y + 28 * s.scale)

      if (n.children > 0) {
        ctx.fillStyle = n.collapsed ? "#1a56db" : "#6b7280"
        ctx.font = "600 " + Math.max(9, 10 * s.scale) + "px ui-monospace, monospace"
        const label = n.collapsed ? "+" + n.children : "\u25be"
        ctx.fillText(label, x + w - 22 * s.scale, y + 7 * s.scale)
      }
      ctx.restore()
      ctx.globalAlpha = 1
    })
  }, [flatNodes, edges])

  useEffect(() => {
    const canvas = canvasRef.current
    const wrap = wrapRef.current
    if (!canvas || !wrap) return

    const layoutCanvas = () => {
      const maxX = Math.max(200, ...flatNodes.map(n => n.x)) + NODE_W + 40
      const maxY = Math.max(200, ...flatNodes.map(n => n.y)) + NODE_H + 90
      canvas.width = maxX
      canvas.height = maxY
      draw()

      // Open the viewport centred on the root process instead of the far-left
      // leaf column (root is centred over its children, so it can be far right).
      const scroller = canvas.parentElement as HTMLElement | null
      const root = flatNodes.reduce((best, n) => (n.y < best.y ? n : best), flatNodes[0])
      if (scroller && root) {
        scroller.scrollLeft = Math.max(0, root.x + NODE_W / 2 - scroller.clientWidth / 2)
        scroller.scrollTop = Math.max(0, root.y - 24)
      }
    }
    layoutCanvas()

    const nodeAt = (mx: number, my: number): number => {
      const s = stateRef.current
      for (let i = flatNodes.length - 1; i >= 0; i--) {
        const n = flatNodes[i]
        const x = wx(n.x), y = wy(n.y)
        if (mx >= x && mx <= x + NODE_W * s.scale && my >= y && my <= y + NODE_H * s.scale) return i
      }
      return -1
    }

    const rafRef: { current: number | null } = { current: null }
    const scheduleDraw = () => {
      if (rafRef.current !== null) return
      rafRef.current = requestAnimationFrame(() => { rafRef.current = null; draw() })
    }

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
        s.hovered = id
        scheduleDraw()
        // full process detail for the hovered node (cards truncate text)
        const el = hoverRef.current
        if (el) {
          if (id >= 0) {
            const fn = flatNodes[id]
            const raw = (treeData?.nodes || []).find(x => x.id === fn.id)
            const pid = raw && raw.pid !== undefined && raw.pid !== null ? String(raw.pid) : fn.id
            const parts = [fn.label, "pid " + pid]
            if (raw?.cmd) parts.push(raw.cmd)
            if (raw?.ts) parts.push(raw.ts)
            el.textContent = parts.join("  |  ")
          } else {
            el.textContent = ""
          }
        }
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
      const mx = e.clientX - r.left, my = e.clientY - r.top
      const idx = nodeAt(mx, my)
      const s = stateRef.current
      if (idx < 0) { s.selected = -1; setSelectedBehavior(null); scheduleDraw(); return }
      const n = flatNodes[idx]

      // chevron zone (right edge): expand / collapse instead of selecting
      const x = wx(n.x)
      const s2 = stateRef.current
      const inChevron = mx > x + NODE_W * s2.scale - 34 * s2.scale
      if (n.children > 0 && inChevron) {
        const next = new Set(collapsedIds)
        if (next.has(n.id)) next.delete(n.id); else next.add(n.id)
        setCollapseState({ key: treeKey, ids: next })
        return
      }

      s.selected = idx
      const raw = (treeData?.nodes || []).find(x2 => x2.id === n.id)
      const pidSource = raw && raw.pid !== undefined && raw.pid !== null ? raw.pid : n.id
      const parsedPid = parseInt(String(pidSource), 10)
      const nodePid = Number.isNaN(parsedPid) ? null : parsedPid
      const matched = behaviors.find(b => {
        const bpid = b.pid ?? b.process_pid
        return nodePid !== null && bpid !== undefined && parseInt(String(bpid)) === nodePid
      })
      if (matched) {
        setSelectedBehavior(matched)
      } else {
        setSelectedBehavior(stubBehavior({
          pid: nodePid ?? undefined,
          process_name: n.label,
          command_line: raw?.cmd || undefined,
          image: raw?.full_path || undefined,
          timestamp: raw?.ts || "",
        }))
      }
      scheduleDraw()
    }

    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = canvas.getBoundingClientRect()
      const mx = e.clientX - r.left, my = e.clientY - r.top
      const f = e.deltaY < 0 ? 1.12 : 0.89
      const s = stateRef.current
      s.panX = mx - (mx - s.panX) * f
      s.panY = my - (my - s.panY) * f
      s.scale = Math.min(2.5, Math.max(0.35, s.scale * f))
      scheduleDraw()
    }

    canvas.addEventListener("mousemove", onMove)
    canvas.addEventListener("mousedown", onDown)
    canvas.addEventListener("click", onClick)
    canvas.addEventListener("wheel", onWheel, { passive: false })
    window.addEventListener("mouseup", onUp)
    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current)
      canvas.removeEventListener("mousemove", onMove)
      canvas.removeEventListener("mousedown", onDown)
      canvas.removeEventListener("click", onClick)
      canvas.removeEventListener("wheel", onWheel)
      window.removeEventListener("mouseup", onUp)
    }
  }, [draw, flatNodes, behaviors, treeData, setSelectedBehavior, collapsedIds, treeKey])

  const fitView = useCallback(() => {
    const st = stateRef.current
    st.scale = 1; st.panX = 16; st.panY = 16
    draw()
  }, [draw])

  if (!graph) {
    return (
      <div style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", color: "var(--t3)", fontFamily: "var(--mono)", gap: 6, background: "var(--bg0)" }}>
        <div style={{ fontSize: 12 }}>No process tree for this behavior.</div>
        <div style={{ fontSize: 11, color: "var(--t3)", maxWidth: 340, textAlign: "center", lineHeight: 1.6 }}>
          {note || "The raw events needed to rebuild the tree are not available for this case."}
        </div>
      </div>
    )
  }

  return (
    <div ref={wrapRef} style={{ flex: 1, position: "relative", overflow: "hidden" }}>
      <div style={{ position: "absolute", inset: 0, overflow: "auto" }}>
        <canvas ref={canvasRef} style={{ display: "block", cursor: "pointer" }} />
      </div>

      <div style={{ position: "absolute", top: 8, left: 14, display: "flex", gap: 10, alignItems: "center", pointerEvents: "none" }}>
        <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t3)" }}>
          showing {flatNodes.length} of {treeData?.nodes?.length ?? 0} processes
        </span>
        <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--t4)" }}>
          click +N to expand a branch | click a node to pin its behaviour | scroll/drag to move
        </span>
      </div>

      <div ref={hoverRef} style={{
        position: "absolute", top: 28, left: 14, right: 14, fontSize: 10,
        fontFamily: "var(--mono)", color: "var(--t2)", pointerEvents: "none",
        whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
      }} />

      <div style={{ position: "absolute", bottom: 28, left: 14, display: "flex", gap: 12, pointerEvents: "none" }}>
        {[{ color: "#e5534b", label: "Execution / Shell" }, { color: "#7b6dd4", label: "Discovery" }, { color: "#9aa1ab", label: "Other process" }].map(({ color, label }) => (
          <div key={label} style={{ display: "flex", alignItems: "center", gap: 5 }}>
            <div style={{ width: 8, height: 8, borderRadius: 1, background: color, flexShrink: 0 }} />
            <span style={{ fontSize: 9, fontFamily: "var(--mono)", color: "var(--t3)" }}>{label}</span>
          </div>
        ))}
      </div>

      <div style={{ position: "absolute", bottom: 8, left: 14, fontSize: 9, fontFamily: "var(--mono)", color: "var(--t3)", pointerEvents: "none" }}>
        Process tree: parent process on top, children below. Same view EDR consoles use for lineage.
      </div>

      <div style={{ position: "absolute", bottom: 8, right: 8, display: "flex", gap: 3 }}>
        {(["+" , "-", "o"] as string[]).map((lbl, i) => {
          const factors = [1.2, 0.83, 0]
          return (
            <div key={lbl} onClick={() => {
              const s = stateRef.current
              if (factors[i] === 0) { s.scale = 1; s.panX = 16; s.panY = 16; }
              else { s.scale = Math.min(2.5, Math.max(0.35, s.scale * factors[i])) }
              draw()
            }} style={{ width: 22, height: 22, background: "var(--bg2)", border: "1px solid var(--ln2)", borderRadius: 2, display: "flex", alignItems: "center", justifyContent: "center", cursor: "pointer", fontSize: 13, color: "var(--t2)", userSelect: "none" }}>{lbl}</div>
          )
        })}
        <div onClick={fitView} title="Reset zoom" style={{ height: 22, padding: "0 7px", background: "var(--bg2)", border: "1px solid var(--ln2)", borderRadius: 2, display: "flex", alignItems: "center", justifyContent: "center", cursor: "pointer", fontSize: 10, color: "var(--t2)", userSelect: "none", fontFamily: "var(--mono)" }}>fit</div>
      </div>
    </div>
  )
}
