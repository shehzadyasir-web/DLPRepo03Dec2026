import { ReactNode, createContext, useContext, useEffect, useMemo, useState } from "react";

export type OverviewRangeDays = 1 | 7 | 30;

const STORAGE_KEY = "dlp-overview-range";

export function overviewRangeLabel(days: OverviewRangeDays): string {
  if (days === 1) return "Last 24 hours";
  if (days === 7) return "Last 7 days";
  return "Last 30 days";
}

/** Short suffix for chart/card titles, e.g. "(24h)", "(7d)". */
export function overviewRangeChartSuffix(days: OverviewRangeDays): string {
  if (days === 1) return "(24h)";
  return `(${days}d)`;
}

type Ctx = {
  days: OverviewRangeDays;
  setDays: (d: OverviewRangeDays) => void;
  label: string;
};

const OverviewRangeContext = createContext<Ctx | null>(null);

function readStored(): OverviewRangeDays {
  const v = localStorage.getItem(STORAGE_KEY);
  if (v === "1" || v === "7" || v === "30") return Number(v) as OverviewRangeDays;
  return 30;
}

export function OverviewRangeProvider({ children }: { children: ReactNode }) {
  const [days, setDays] = useState<OverviewRangeDays>(readStored);
  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, String(days));
  }, [days]);
  const value = useMemo(() => ({ days, setDays, label: overviewRangeLabel(days) }), [days]);
  return <OverviewRangeContext.Provider value={value}>{children}</OverviewRangeContext.Provider>;
}

export function useOverviewRange(): Ctx {
  const ctx = useContext(OverviewRangeContext);
  if (!ctx) throw new Error("useOverviewRange requires OverviewRangeProvider");
  return ctx;
}