/**
 * Human-readable Nostr event preview formatting for the signing approval prompt.
 * Pure module (no DOM or chrome.*) so Node tests can verify it directly.
 */

const KIND_LABELS = {
  0: 'Profile metadata',
  1: 'Public note',
  3: 'Follow list',
  4: 'Encrypted direct message (legacy)',
  5: 'Deletion request',
  6: 'Repost',
  7: 'Reaction',
  13: 'Sealed message (NIP-59)',
  14: 'Direct message',
  1059: 'Gift-wrapped message (NIP-59)',
  9734: 'Zap request',
  10002: 'Relay list',
  22242: 'Relay authentication',
  24242: 'Media upload authorization',
  27235: 'HTTP / Solid authentication',
  30023: 'Long-form article'
};

const MAX_CONTENT_CHARS = 400;
const MAX_PREVIEW_TAGS = 10;
const MAX_TAG_VALUE_CHARS = 120;

/**
 * Return a plain-English label for a Nostr event kind.
 * @param {number} kind
 * @returns {string}
 */
export function describeEventKind (kind) {
  if (typeof kind !== 'number' || !Number.isFinite(kind)) return 'Nostr event';
  return KIND_LABELS[kind] || `Event kind ${kind}`;
}

/**
 * Build a compact, URL-safe JSON preview string for an unsigned Nostr event.
 * Keeps key tags visible (unlike a bare tag count) while bounding size so the
 * approval popup query string stays small.
 * @param {object} event
 * @returns {string}
 */
export function buildEventPreviewPayload (event) {
  const kind = Number(event?.kind);
  const rawContent = typeof event?.content === 'string' ? event.content : '';
  const content = rawContent.length > MAX_CONTENT_CHARS
    ? `${rawContent.slice(0, MAX_CONTENT_CHARS)}…`
    : rawContent;

  const rawTags = Array.isArray(event?.tags) ? event.tags : [];
  const tags = rawTags.slice(0, MAX_PREVIEW_TAGS).map((tag) => {
    if (!Array.isArray(tag)) return [];
    return tag.slice(0, 4).map((part) => {
      const str = String(part ?? '');
      return str.length > MAX_TAG_VALUE_CHARS ? `${str.slice(0, MAX_TAG_VALUE_CHARS)}…` : str;
    });
  });

  return JSON.stringify({
    kind,
    content,
    tags,
    tagCount: rawTags.length
  });
}

/**
 * Parse a preview string from the approval URL into structured summary rows
 * plus pretty-printed raw JSON for inspection.
 * @param {string} rawPreview
 * @returns {{ rows: Array<{label: string, value: string, mono?: boolean}>, rawText: string } | null}
 */
export function summarizePreview (rawPreview) {
  if (typeof rawPreview !== 'string' || !rawPreview.trim()) return null;

  let parsed;
  try {
    parsed = JSON.parse(rawPreview);
  } catch {
    return { rows: [], rawText: rawPreview };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { rows: [], rawText: JSON.stringify(parsed, null, 2) };
  }

  const rows = [];
  if (typeof parsed.kind === 'number') {
    const label = KIND_LABELS[parsed.kind];
    rows.push({
      label: 'Event type',
      value: label ? `${label} (kind ${parsed.kind})` : `Kind ${parsed.kind}`
    });
  }

  const tags = Array.isArray(parsed.tags) ? parsed.tags : [];
  const findTag = (name) => tags.find((t) => Array.isArray(t) && t[0] === name && t[1]);

  const urlTag = findTag('u');
  const methodTag = findTag('method');
  const relayTag = findTag('relay');
  if (methodTag) rows.push({ label: 'HTTP method', value: String(methodTag[1]), mono: true });
  if (urlTag) rows.push({ label: 'Target URL', value: String(urlTag[1]), mono: true });
  if (relayTag) rows.push({ label: 'Relay', value: String(relayTag[1]), mono: true });

  if (typeof parsed.content === 'string' && parsed.content.length > 0) {
    rows.push({ label: 'Content', value: parsed.content });
  }

  const tagCount = typeof parsed.tagCount === 'number'
    ? parsed.tagCount
    : typeof parsed.tags === 'number'
      ? parsed.tags
      : tags.length;

  if (tagCount > 0) {
    const extraTags = tags
      .filter((t) => Array.isArray(t) && t.length > 0 && !['u', 'method', 'relay'].includes(t[0]))
      .slice(0, 4)
      .map((t) => t.join(': '));
    const tagSummary = extraTags.length
      ? `${tagCount} total (${extraTags.join(', ')}${tagCount > extraTags.length ? ', …' : ''})`
      : `${tagCount} tag${tagCount === 1 ? '' : 's'}`;
    rows.push({ label: 'Tags', value: tagSummary, mono: extraTags.length > 0 });
  }

  return {
    rows,
    rawText: JSON.stringify(parsed, null, 2)
  };
}
