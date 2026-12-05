// PHASE 3.9 — Shared image fallback.
// Prevents broken-image icons / empty containers when an external image fails to load
// (404, hotlink block, offline). The fallback is a neutral inline SVG so no extra
// network request is made and the layout box is preserved.

export const FALLBACK_IMAGE_DATA_URL =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="600" viewBox="0 0 1200 600">' +
      '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">' +
      '<stop offset="0" stop-color="#1e293b"/><stop offset="1" stop-color="#0f172a"/>' +
      '</linearGradient></defs>' +
      '<rect width="1200" height="600" fill="url(#g)"/>' +
      '<g fill="none" stroke="#64748b" stroke-width="8" stroke-linecap="round" stroke-linejoin="round">' +
      '<rect x="500" y="210" width="200" height="170" rx="16"/>' +
      '<path d="M500 340 L560 280 L610 330 L650 300 L700 350"/>' +
      '<circle cx="545" cy="255" r="16"/>' +
      '</g>' +
      '<text x="600" y="450" fill="#94a3b8" font-family="sans-serif" font-size="34" text-anchor="middle">' +
      'DIGITAL SOS</text>' +
      '</svg>',
  );

export interface ImageErrorLike {
  currentTarget: HTMLImageElement;
}

/**
 * Inline `onError` handler. Applies the fallback once and guards against loops.
 * Usage: <img ... onError={applyImageFallback} />
 */
export function applyImageFallback(event: ImageErrorLike): void {
  const img = event.currentTarget;
  if (!img || img.dataset.fallbackApplied === 'true') return;
  img.dataset.fallbackApplied = 'true';
  img.src = FALLBACK_IMAGE_DATA_URL;
}