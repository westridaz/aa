// Deterministic, well-spread color per zone id (golden-angle hue).
// Only the hue is chosen here. The lightness of the text and of the fill belongs to the theme (style.css,
// .badge.zone), so the label keeps 4.5:1 against its own fill in the light and in the dark theme (R6.2.5).
export function zoneHue(id) {
  return Math.round((Number(id) * 137.508 + 40) % 360)
}

export function zoneStyle(id) {
  return { '--zh': zoneHue(id) }
}
