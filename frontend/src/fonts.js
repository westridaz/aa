// The fonts a person can pick. Each one is bundled with the app and only downloaded when it is chosen,
// so nothing is fetched from outside and the sign-in page works the same way.
const SANS = 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif'
const MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'

export const FONTS = [
  { key: 'system', label: 'System UI', stack: SANS },
  { key: 'geist', label: 'Geist', stack: `'Geist Variable', ${SANS}`, load: () => import('./fonts/geist.css') },
  { key: 'inter', label: 'Inter', stack: `'Inter Variable', ${SANS}`, load: () => import('./fonts/inter.css') },
  { key: 'plus-jakarta-sans', label: 'Plus Jakarta Sans', stack: `'Plus Jakarta Sans Variable', ${SANS}`, load: () => import('./fonts/plus-jakarta-sans.css') },
  { key: 'dm-sans', label: 'DM Sans', stack: `'DM Sans Variable', ${SANS}`, load: () => import('./fonts/dm-sans.css') },
  { key: 'outfit', label: 'Outfit', stack: `'Outfit Variable', ${SANS}`, load: () => import('./fonts/outfit.css') },
  { key: 'space-grotesk', label: 'Space Grotesk', stack: `'Space Grotesk Variable', ${SANS}`, load: () => import('./fonts/space-grotesk.css') },
  { key: 'sofia-sans', label: 'Sofia Sans', stack: `'Sofia Sans Variable', ${SANS}`, load: () => import('./fonts/sofia-sans.css') },
  { key: 'nunito', label: 'Nunito', stack: `'Nunito Variable', ${SANS}`, load: () => import('./fonts/nunito.css') },
  { key: 'poppins', label: 'Poppins', stack: `'Poppins', ${SANS}`, load: () => import('./fonts/poppins.css') },
  { key: 'montserrat', label: 'Montserrat', stack: `'Montserrat Variable', ${SANS}`, load: () => import('./fonts/montserrat.css') },
  { key: 'raleway', label: 'Raleway', stack: `'Raleway Variable', ${SANS}`, load: () => import('./fonts/raleway.css') },
  { key: 'manrope', label: 'Manrope', stack: `'Manrope Variable', ${SANS}`, load: () => import('./fonts/manrope.css') },
  { key: 'roboto', label: 'Roboto', stack: `'Roboto Variable', ${SANS}`, load: () => import('./fonts/roboto.css') },
  { key: 'open-sans', label: 'Open Sans', stack: `'Open Sans Variable', ${SANS}`, load: () => import('./fonts/open-sans.css') },
  { key: 'lato', label: 'Lato', stack: `'Lato', ${SANS}`, load: () => import('./fonts/lato.css') },
  { key: 'source-sans-3', label: 'Source Sans 3', stack: `'Source Sans 3 Variable', ${SANS}`, load: () => import('./fonts/source-sans-3.css') },
  { key: 'work-sans', label: 'Work Sans', stack: `'Work Sans Variable', ${SANS}`, load: () => import('./fonts/work-sans.css') },
  { key: 'fira-sans', label: 'Fira Sans', stack: `'Fira Sans', ${SANS}`, load: () => import('./fonts/fira-sans.css') },
  { key: 'ibm-plex-sans', label: 'IBM Plex Sans', stack: `'IBM Plex Sans', ${SANS}`, load: () => import('./fonts/ibm-plex-sans.css') },
  { key: 'public-sans', label: 'Public Sans', stack: `'Public Sans Variable', ${SANS}`, load: () => import('./fonts/public-sans.css') },
  { key: 'ubuntu', label: 'Ubuntu', stack: `'Ubuntu', ${SANS}`, load: () => import('./fonts/ubuntu.css') },
  { key: 'jetbrains-mono', label: 'JetBrains Mono', stack: `'JetBrains Mono Variable', ${MONO}`, load: () => import('./fonts/jetbrains-mono.css') },
  { key: 'fira-code', label: 'Fira Code', stack: `'Fira Code Variable', ${MONO}`, load: () => import('./fonts/fira-code.css') },
  { key: 'quicksand', label: 'Quicksand', stack: `'Quicksand Variable', ${SANS}`, load: () => import('./fonts/quicksand.css') },
  { key: 'comfortaa', label: 'Comfortaa', stack: `'Comfortaa Variable', ${SANS}`, load: () => import('./fonts/comfortaa.css') },
  { key: 'arial', label: 'Arial / Helvetica', stack: 'Arial, "Helvetica Neue", Helvetica, sans-serif' },
  { key: 'serif', label: 'Georgia / Serif', stack: 'Georgia, "Times New Roman", Times, serif' },
  { key: 'mono', label: 'Monospace', stack: MONO },
]

export const FONT_KEYS = FONTS.map((f) => f.key)
const byKey = Object.fromEntries(FONTS.map((f) => [f.key, f]))
const loaded = new Set()

// Make sure a font's files are loaded, then resolve with its CSS font-family stack.
export async function useFont(key) {
  const f = byKey[key] || byKey.system
  if (f.load && !loaded.has(f.key)) {
    loaded.add(f.key)
    try { await f.load() } catch { loaded.delete(f.key) }
  }
  return f.stack
}
export const fontStack = (key) => (byKey[key] || byKey.system).stack
