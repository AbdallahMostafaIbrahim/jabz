// One icon set, drawn on a 24px grid with round 1.75px strokes (Lucide-style
// geometry, authored here so the app ships no icon dependency).
import type { ReactNode, SVGProps } from "react";

export interface IconProps extends Omit<SVGProps<SVGSVGElement>, "children"> {
  size?: number;
  strokeWidth?: number;
}

function make(name: string, body: ReactNode) {
  const C = ({ size = 16, strokeWidth = 1.75, ...rest }: IconProps) => (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={rest["aria-label"] ? undefined : true}
      role={rest["aria-label"] ? "img" : undefined}
      focusable="false"
      {...rest}
    >
      {body}
    </svg>
  );
  C.displayName = name;
  return C;
}

export const ListTree = make(
  "ListTree",
  <>
    <path d="M21 12h-8M21 6H8M21 18h-8" />
    <path d="M3 6v4c0 1.1.9 2 2 2h3M3 10v6c0 1.1.9 2 2 2h3" />
  </>,
);
export const ScrollText = make(
  "ScrollText",
  <>
    <path d="M15 12h-5M15 8h-5" />
    <path d="M19 17V5a2 2 0 0 0-2-2H4" />
    <path d="M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3" />
  </>,
);
export const Activity = make("Activity", <path d="M22 12h-4l-3 9L9 3l-3 9H2" />);
export const Copy = make(
  "Copy",
  <>
    <rect x="8" y="8" width="14" height="14" rx="2" />
    <path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2" />
  </>,
);
export const Check = make("Check", <path d="M20 6 9 17l-5-5" />);
export const Unplug = make(
  "Unplug",
  <>
    <path d="m19 5 3-3M2 22l3-3" />
    <path d="M6.3 20.3a2.4 2.4 0 0 0 3.4 0L12 18l-6-6-2.3 2.3a2.4 2.4 0 0 0 0 3.4Z" />
    <path d="M7.5 13.5 10 11M10.5 16.5 13 14" />
    <path d="m12 6 6 6 2.3-2.3a2.4 2.4 0 0 0 0-3.4l-2.6-2.6a2.4 2.4 0 0 0-3.4 0Z" />
  </>,
);
export const Loader = make(
  "Loader",
  <path d="M12 2v4M12 18v4M4.9 4.9l2.9 2.9M16.2 16.2l2.9 2.9M2 12h4M18 12h4M4.9 19.1l2.9-2.9M16.2 7.8l2.9-2.9" />,
);
export const AlertTriangle = make(
  "AlertTriangle",
  <>
    <path d="m21.7 18-8-14a2 2 0 0 0-3.5 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3Z" />
    <path d="M12 9v4M12 17h.01" />
  </>,
);
export const CheckCircle = make(
  "CheckCircle",
  <>
    <circle cx="12" cy="12" r="10" />
    <path d="m9 12 2 2 4-4" />
  </>,
);
export const Info = make(
  "Info",
  <>
    <circle cx="12" cy="12" r="10" />
    <path d="M12 16v-4M12 8h.01" />
  </>,
);
export const X = make("X", <path d="M18 6 6 18M6 6l12 12" />);
export const XCircle = make(
  "XCircle",
  <>
    <circle cx="12" cy="12" r="10" />
    <path d="m15 9-6 6M9 9l6 6" />
  </>,
);
export const ArrowDown = make("ArrowDown", <path d="M12 5v14M19 12l-7 7-7-7" />);
export const ArrowUp = make("ArrowUp", <path d="m5 12 7-7 7 7M12 19V5" />);
export const Lock = make(
  "Lock",
  <>
    <rect x="3" y="11" width="18" height="11" rx="2" />
    <path d="M7 11V7a5 5 0 0 1 10 0v4" />
  </>,
);
export const Search = make(
  "Search",
  <>
    <circle cx="11" cy="11" r="7" />
    <path d="m21 21-4.3-4.3" />
  </>,
);
export const Gauge = make(
  "Gauge",
  <>
    <path d="m12 14 4-4" />
    <path d="M3.3 19a10 10 0 1 1 17.4 0" />
  </>,
);
export const OctagonX = make(
  "OctagonX",
  <>
    <path d="M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9Z" />
    <path d="m15 9-6 6M9 9l6 6" />
  </>,
);
export const Play = make("Play", <path d="M6 3l14 9-14 9V3Z" />);
export const Snowflake = make(
  "Snowflake",
  <>
    <path d="M12 2v20M2 12h20" />
    <path d="m20 16-4-4 4-4M4 8l4 4-4 4M16 4l-4 4-4-4M8 20l4-4 4 4" />
  </>,
);
export const Square = make("Square", <rect x="5" y="5" width="14" height="14" rx="2" />);
export const Ban = make(
  "Ban",
  <>
    <circle cx="12" cy="12" r="10" />
    <path d="m4.9 4.9 14.2 14.2" />
  </>,
);
export const RotateCcw = make(
  "RotateCcw",
  <>
    <path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
    <path d="M3 3v5h5" />
  </>,
);
export const Plus = make("Plus", <path d="M5 12h14M12 5v14" />);
export const Trash = make(
  "Trash",
  <>
    <path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
  </>,
);
export const History = make(
  "History",
  <>
    <path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
    <path d="M3 3v5h5M12 7v5l4 2" />
  </>,
);
export const Bot = make(
  "Bot",
  <>
    <rect x="4" y="8" width="16" height="12" rx="2" />
    <path d="M12 8V4H8M2 14h2M20 14h2M15 13v2M9 13v2" />
  </>,
);
export const Terminal = make(
  "Terminal",
  <>
    <path d="m4 17 6-6-6-6M12 19h8" />
  </>,
);
export const Monitor = make(
  "Monitor",
  <>
    <rect x="2" y="3" width="20" height="14" rx="2" />
    <path d="M8 21h8M12 17v4" />
  </>,
);
export const Clock = make(
  "Clock",
  <>
    <circle cx="12" cy="12" r="10" />
    <path d="M12 6v6l4 2" />
  </>,
);
