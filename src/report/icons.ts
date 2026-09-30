/**
 * Burtson Icons used by the HTML report (https://icons.burtson.ai, ISC licence,
 * `@burtson-labs/icons`). 24px grid, 2px stroke.
 *
 * Each icon is drawn as a CSS mask so it takes the surrounding text colour in
 * both themes. By default the geometry below is embedded as a data: URI and the
 * page makes no network request. With `--html-icons cdn` the mask points at
 * `https://icons.burtson.ai/svg/<name>.svg` instead; if the CDN is unreachable
 * the icon simply does not draw, and every icon sits next to a text label, so
 * nothing is lost. Copied from the CDN; keep the two in step.
 */

export const ICON_CDN = 'https://icons.burtson.ai/svg/';

export const ICONS = {
  'shield-scan': '<path d="M12 2.5 4 5.5v6c0 4.9 3.4 8.6 8 10 4.6-1.4 8-5.1 8-10v-6z"/><path d="M8 8h3M13 16h3M8 12h8"/>',
  'shield-proof': '<path d="M12 2.5 4 5.5v6c0 4.9 3.4 8.6 8 10 4.6-1.4 8-5.1 8-10v-6z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
  'shield-pattern': '<path d="M12 2.5 4 5.5v6c0 4.9 3.4 8.6 8 10 4.6-1.4 8-5.1 8-10v-6z"/><path d="M8 9h.01M12 9h.01M16 9h.01M10 14h.01M14 14h.01"/>',
  'shield-question': '<path d="M12 2.5 4 5.5v6c0 4.9 3.4 8.6 8 10 4.6-1.4 8-5.1 8-10v-6z"/><path d="M9.8 9.6a2.3 2.3 0 0 1 4.4.8c0 1.5-2.2 2.1-2.2 2.1"/><path d="M12 15.8h.01"/>',
  'shield-refuted': '<path d="M12 2.5 4 5.5v6c0 4.9 3.4 8.6 8 10 4.6-1.4 8-5.1 8-10v-6z"/><path d="m9.5 9.5 5 5M14.5 9.5l-5 5"/>',
  'eye-off': '<path d="M9.9 6a9.8 9.8 0 0 1 2.1-.5c6 0 9.5 6.5 9.5 6.5a16 16 0 0 1-2.3 3.1"/><path d="M6.4 7.2C3.8 8.9 2.5 12 2.5 12s3.5 6.5 9.5 6.5a9 9 0 0 0 4.3-1.1"/><path d="M4 4l16 16"/><path d="M10.2 10.3a2.5 2.5 0 0 0 3.5 3.5"/>',
  'shield-alert': '<path d="M12 2.5 4 5.5v6c0 4.9 3.4 8.6 8 10 4.6-1.4 8-5.1 8-10v-6z"/><path d="M12 8v4.5"/><path d="M12 15.7h.01"/>',
  'alert-triangle': '<path d="M10.5 4.5 3 17.5a1.5 1.5 0 0 0 1.5 2h15a1.5 1.5 0 0 0 1.5-2L13.5 4.5a1.5 1.5 0 0 0-3 0z"/><path d="M12 9.5v4"/><path d="M12 16.5h.01"/>',
  'check-circle': '<circle cx="12" cy="12" r="9"/><path d="m8.5 12.5 2.5 2.5 4.5-5"/>',
  'file-code': '<path d="M13.5 3.5H7A1.5 1.5 0 0 0 5.5 5v14A1.5 1.5 0 0 0 7 20.5h10a1.5 1.5 0 0 0 1.5-1.5V8.5z"/><path d="M13.5 3.5v5h5"/><path d="m10 12-2 2 2 2"/><path d="m14 12 2 2-2 2"/>',
  'terminal': '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="m7 10 2.5 2.5L7 15"/><path d="M12 15h4.5"/>',
  'wrench': '<path d="M15.3 4.2a4.5 4.5 0 0 0-5.1 6.3l-6 6a1.8 1.8 0 0 0 2.6 2.6l6-6a4.5 4.5 0 0 0 6.3-5.1l-2.7 2.7-2.3-.6-.6-2.3z"/>',
  'agent': '<path d="M4.5 6A1.5 1.5 0 0 1 6 4.5h12A1.5 1.5 0 0 1 19.5 6v9a1.5 1.5 0 0 1-1.5 1.5H9l-4.5 4z"/><path d="M12 7.5l1 2.5 2.5 1-2.5 1-1 2.5-1-2.5-2.5-1 2.5-1z"/>',
  'list-checks': '<path d="m3.5 6.5 1.5 1.5 3-3"/><path d="m3.5 13.5 1.5 1.5 3-3"/><path d="M11.5 7h9M11.5 14h9M4.5 19.5h16"/>',
  'gauge': '<path d="M4.5 18.5a8.5 8.5 0 1 1 15 0"/><path d="m12 15 4-4"/><path d="M12 15h.01"/>',
  'git-branch': '<circle cx="7" cy="5.5" r="2"/><circle cx="7" cy="18.5" r="2"/><circle cx="17" cy="7.5" r="2"/><path d="M7 7.5v9"/><path d="M17 9.5a5 5 0 0 1-5 5H9.5a2.5 2.5 0 0 0-2.5 2"/>',
  'report-findings': '<path d="M14 2.5H6.5a2 2 0 0 0-2 2v15a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8z"/><path d="M14 2.5V8h5.5"/><path d="M8.5 12h7M8.5 15.5h5M8.5 19h2.5"/>',
  'filter': '<path d="M4 5.5h16l-6 7v5.5l-4 1.5v-7z"/>',
  'scale': '<path d="M12 4v16.5M8 20.5h8M5 7.5h14"/><path d="M12 4.5h.01"/><path d="m5 7.5-2.5 6a3 3 0 0 0 5 0z"/><path d="m19 7.5-2.5 6a3 3 0 0 0 5 0z"/>',
  'sandbox-lock': '<path d="M20.5 7.5 12 3 3.5 7.5v9L12 21l8.5-4.5z"/><path d="M3.5 7.5 12 12l8.5-4.5M12 12v9"/><rect x="14.5" y="12.5" width="4" height="3.5" rx=".75"/><path d="M15.5 12.5v-1a1 1 0 0 1 2 0v1"/>',
  'burtson-labs-vial': '<path d="M6.5 3h11"/><path d="M8 3v14.5a4 4 0 0 0 8 0V3"/><path d="M8 13h8"/><path d="M13 6.5h.01M11.5 9h.01M13 11h.01M11 16.5h.01"/>',
} as const;

export type IconName = keyof typeof ICONS;

/** The icon as a standalone SVG document, for a `data:` URI. */
export function iconSvg(name: IconName): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${ICONS[name]}</svg>`;
}
