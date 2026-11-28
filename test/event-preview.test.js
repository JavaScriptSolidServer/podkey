import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildEventPreviewPayload,
  describeEventKind,
  summarizePreview
} from '../src/event-preview.js';

describe('describeEventKind', () => {
  it('labels well-known Nostr event kinds', () => {
    assert.equal(describeEventKind(0), 'Profile metadata');
    assert.equal(describeEventKind(1), 'Public note');
    assert.equal(describeEventKind(22242), 'Relay authentication');
    assert.equal(describeEventKind(27235), 'HTTP / Solid authentication');
  });

  it('falls back gracefully for unknown kinds', () => {
    assert.equal(describeEventKind(99999), 'Event kind 99999');
    assert.equal(describeEventKind(NaN), 'Nostr event');
  });
});

describe('buildEventPreviewPayload & summarizePreview', () => {
  it('preserves key tags (URL, method, relay) for structured approval review', () => {
    const raw = buildEventPreviewPayload({
      kind: 27235,
      content: '',
      tags: [
        ['u', 'https://alice.solid.social/private/notes.ttl'],
        ['method', 'PUT'],
        ['payload', 'abcd'.repeat(16)]
      ]
    });
    const summary = summarizePreview(raw);
    assert.ok(summary);
    const byLabel = Object.fromEntries(summary.rows.map((r) => [r.label, r.value]));
    assert.equal(byLabel['Event type'], 'HTTP / Solid authentication (kind 27235)');
    assert.equal(byLabel['HTTP method'], 'PUT');
    assert.equal(byLabel['Target URL'], 'https://alice.solid.social/private/notes.ttl');
    assert.match(byLabel.Tags, /3 total/);
  });

  it('bounds long content and large tag lists in the preview payload', () => {
    const raw = buildEventPreviewPayload({
      kind: 1,
      content: 'a'.repeat(1000),
      tags: Array.from({ length: 25 }, (_, i) => ['t', `tag-${i}`])
    });
    const parsed = JSON.parse(raw);
    assert.equal(parsed.content.length, 401);
    assert.equal(parsed.tags.length, 10);
    assert.equal(parsed.tagCount, 25);
  });

  it('handles non-JSON preview strings gracefully without throwing', () => {
    const summary = summarizePreview('plain text preview');
    assert.deepEqual(summary, { rows: [], rawText: 'plain text preview' });
    assert.equal(summarizePreview(''), null);
  });
});
