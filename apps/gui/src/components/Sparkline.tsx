import { useEffect, useRef } from "react";
import uPlot from "uplot";

function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

/** A filled sparkline: x in seconds, no axes. Rebuilds on theme change. */
export function Sparkline({
  xs,
  ys,
  max,
  headroom = 1.15,
  label,
}: {
  xs: number[];
  ys: number[];
  /** Fixed upper bound for the y range (e.g. 100 for one core); grows if exceeded. */
  max?: number;
  /** Top of the y range as a multiple of the peak (flat series sit lower with more). */
  headroom?: number;
  label: string;
}) {
  const box = useRef<HTMLDivElement>(null);
  const plot = useRef<uPlot | null>(null);
  const data = useRef<uPlot.AlignedData>([xs, ys]);
  data.current = [xs, ys];
  const maxRef = useRef(max);
  maxRef.current = max;
  const headRef = useRef(headroom);
  headRef.current = headroom;

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    let disposed = false;

    const build = () => {
      plot.current?.destroy();
      const stroke = cssVar("--accent") || "#2257d6";
      const opts: uPlot.Options = {
        width: el.clientWidth || 320,
        height: el.clientHeight || 52,
        legend: { show: false },
        cursor: { show: false },
        select: { show: false, left: 0, top: 0, width: 0, height: 0 },
        padding: [6, 0, 2, 0],
        axes: [{ show: false }, { show: false }],
        scales: {
          x: { time: false },
          y: {
            range: (_u, _min, dataMax) => [0, Math.max(maxRef.current ?? 0, dataMax * headRef.current, 1e-6)],
          },
        },
        series: [
          {},
          {
            stroke,
            width: 1.5,
            fill: stroke + "22",
            points: { show: false },
            spanGaps: true,
          },
        ],
      };
      plot.current = new uPlot(opts, data.current, el);
    };
    build();

    const ro = new ResizeObserver(() => {
      if (disposed || !plot.current) return;
      plot.current.setSize({ width: el.clientWidth, height: el.clientHeight || 52 });
    });
    ro.observe(el);
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    mq.addEventListener("change", build);
    return () => {
      disposed = true;
      ro.disconnect();
      mq.removeEventListener("change", build);
      plot.current?.destroy();
      plot.current = null;
    };
  }, []);

  useEffect(() => {
    plot.current?.setData([xs, ys]);
  }, [xs, ys]);

  return <div className="chart-box" ref={box} role="img" aria-label={label} />;
}
