/** Mask sensitive substrings for display (never show full PAN/NRIC in default UI). */
export function redactSnippet(text: string, kind?: string): string {
  if (!text) return "—";
  const t = text.trim();
  if (kind === "pan" || /\d{13,19}/.test(t.replace(/\s|-/g, ""))) {
    const digits = t.replace(/\D/g, "");
    if (digits.length >= 13) return `···· ${digits.slice(-4)}`;
  }
  if (t.length <= 8) return "····";
  return `${t.slice(0, 3)}···${t.slice(-3)}`;
}

export function highlightMatch(sample: string, pattern: string, isRegex: boolean): { text: string; matches: number } {
  if (!sample) return { text: "", matches: 0 };
  try {
    if (isRegex) {
      const re = new RegExp(pattern, "gi");
      let n = 0;
      const text = sample.replace(re, (m) => {
        n += 1;
        return `⟦${m}⟧`;
      });
      return { text, matches: n };
    }
    const parts = pattern.split(",").map((p) => p.trim()).filter(Boolean);
    let text = sample;
    let n = 0;
    for (const p of parts) {
      const idx = text.toLowerCase().indexOf(p.toLowerCase());
      if (idx >= 0) {
        n += 1;
        text = `${text.slice(0, idx)}⟦${text.slice(idx, idx + p.length)}⟧${text.slice(idx + p.length)}`;
      }
    }
    return { text, matches: n };
  } catch {
    return { text: sample, matches: 0 };
  }
}