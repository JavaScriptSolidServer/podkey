/**
 * Podkey - starts the bundled JSON / JSON-LD viewer (#48).
 *
 * Registered by src/content-scripts.js, after vendor/json-viewer/json-viewer.js,
 * and only while "View JSON pages" is switched on in the popup; a site Podkey is
 * switched off for is left out like the other scripts. So being loaded at all
 * means the setting is on.
 *
 * solidosLink adds an "Open in SolidOS" link beside the Viewer / Raw switch: a
 * plain link to the SolidOS data browser with this page's address (or the thing
 * the document is about: its main entity, #me or #this). Nothing is requested
 * unless the person clicks it.
 *
 * The viewer acts only when the page is a JSON or JSON Lines response shown as
 * text. It reads no storage, sends no messages and makes no requests, and this
 * script touches neither chrome.runtime nor the bridge (src/injected.js), which
 * runs in the same isolated world.
 */
globalThis.SolidJsonViewer?.start({ enabled: true, solidosLink: true });
