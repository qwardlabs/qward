// Generic glyphs drawn for this page (no third-party marks).
const g = (body: string) =>
  `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="#2b48f2" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;

export const ICONS = {
  chain: g('<rect x="3" y="8" width="8" height="8" rx="2.5"/><rect x="13" y="8" width="8" height="8" rx="2.5"/><path d="M11 12h2"/>'),
  evm: g('<rect x="4" y="4" width="16" height="16" rx="4"/><path d="M8 10h8M8 14h5"/>'),
  local: g('<rect x="3" y="5" width="18" height="12" rx="2"/><path d="M7 9l2.5 2L7 13M12 13h4M9 20h6"/>'),
  terminal: g('<path d="M5 8l4 4-4 4M12 16h7"/>'),
  code: g('<path d="M9 7l-5 5 5 5M15 7l5 5-5 5"/>'),
  device: g('<rect x="7" y="3" width="10" height="18" rx="2.5"/><path d="M10 7h4M12 17h0"/>'),
  key: g('<circle cx="8" cy="12" r="4"/><path d="M12 12h8M17 12v3M20 12v2"/>'),
};
