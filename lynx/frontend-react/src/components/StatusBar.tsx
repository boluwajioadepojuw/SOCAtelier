// Bottom status strip: severity legend only.
export default function StatusBar() {
  const item = (label: string, color: string) => (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
      <i style={{ width: 8, height: 8, borderRadius: 2, background: color, display: "inline-block" }} />
      <span style={{ color: "var(--t3)" }}>{label}</span>
    </span>
  )
  return (
    <div style={{
      height: 26, flexShrink: 0, background: "var(--bg1)",
      borderTop: "1px solid var(--ln2)", display: "flex", alignItems: "center",
      padding: "0 16px", gap: 16, fontSize: 11,
    }}>
      <span style={{ color: "var(--t3)" }}>Severity</span>
      {item("Critical", "var(--red)")}
      {item("High", "#b54708")}
      {item("Medium", "var(--amb)")}
      {item("Low", "var(--t4)")}
      <span style={{ flex: 1 }} />
      <span style={{ color: "var(--t4)" }}>Elastic, Suricata and Sysmon telemetry</span>
    </div>
  )
}
