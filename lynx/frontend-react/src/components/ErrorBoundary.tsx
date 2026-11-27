import { Component, type ReactNode } from "react"

interface Props {
  children: ReactNode
}

interface State {
  error: Error | null
}

// Last line of defence: if a render throws, show the error instead of a blank
// white page. The dev server can recover from a stale module cache, but a
// white screen tells nobody what happened.
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null }

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  render() {
    if (this.state.error) {
      return (
        <div style={{
          height: "100%", overflow: "auto", padding: 24, background: "var(--bg0)",
          color: "var(--t1)", fontFamily: "var(--mono)", fontSize: 12, lineHeight: 1.6,
        }}>
          <div style={{ fontWeight: 600, marginBottom: 8, fontFamily: "system-ui, sans-serif" }}>
            The console hit an error while rendering.
          </div>
          <pre style={{ whiteSpace: "pre-wrap", color: "var(--t2)" }}>
            {this.state.error.stack || this.state.error.message}
          </pre>
          <button
            onClick={() => this.setState({ error: null })}
            style={{
              marginTop: 12, padding: "5px 12px", border: "1px solid var(--ln3)",
              background: "var(--bg1)", color: "var(--t1)", borderRadius: 3, cursor: "pointer",
            }}
          >
            Try again
          </button>
        </div>
      )
    }
    return this.props.children
  }
}
