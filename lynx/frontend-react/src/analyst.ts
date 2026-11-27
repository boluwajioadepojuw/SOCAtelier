// Analyst identity: who is using this console on this machine.
// No auth system in the lab, so the name is stored locally and used whenever a
// human action needs an owner (take case, handover note, action log).

const KEY = "lynx.analyst"
export const DEFAULT_ANALYST = "soc-l1"

export function getAnalyst(): string {
  try {
    return localStorage.getItem(KEY) || DEFAULT_ANALYST
  } catch {
    return DEFAULT_ANALYST
  }
}

export function setAnalyst(name: string): string {
  const clean = name.trim() || DEFAULT_ANALYST
  try {
    localStorage.setItem(KEY, clean)
  } catch {
    // storage unavailable (private mode): keep working with the default
  }
  return clean
}
