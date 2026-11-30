# Podkey Privacy Policy

_Last updated: 2026-11-28_

Podkey is a browser extension that holds a Nostr/[did:nostr](https://nostrcg.github.io/did-nostr/)
key on your device and uses it to sign Nostr events ([NIP-07](https://github.com/nostr-protocol/nips/blob/master/07.md))
and to authenticate to [Solid](https://solidproject.org) pods over
[NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md). It is a
**local signer**: your key never leaves your device, and Podkey has no servers,
no accounts, and no analytics. The one optional feature that talks to the
network, sidechain spends, is off until you turn it on; see
[Sidechain spends (opt-in)](#sidechain-spends-opt-in).

## What Podkey stores, and where

All data is stored **locally** in the browser's extension storage. Nothing is
sent to the Podkey developers. Nothing is sent to anyone else unless you turn on
sidechain spends (below).

| Data | Where | Notes |
|------|-------|-------|
| **Private key** | `chrome.storage.local`, **encrypted** | Stored only as an AES-256-GCM ciphertext, wrapped by a key derived from your passphrase with scrypt. The plaintext key is never written to disk. Older versions stored the key in plaintext; if one of those is still present, Podkey offers to seal it into this encrypted form and then deletes the plaintext. |
| **Private key (unlocked)** | `chrome.storage.session`, in-memory | After you unlock with your passphrase, the decrypted key is held in memory for the browser session so signing is fast. It is cleared when the browser closes. |
| **Public key** | `chrome.storage.local` | Your `did:nostr` identity. Not secret. |
| **Trusted origins** | `chrome.storage.local` | The sites you have approved to sign without re-prompting, and an optional per-site auto-sign preference. You can revoke any of them from the popup. |
| **Disabled sites** | `chrome.storage.local` | Sites where you have switched Podkey off, so it neither provides `window.nostr` nor signs there. |
| **Passkey configuration** | `chrome.storage.local` | Only if you unlock with a passkey: the credential ID, transports and salts the passkey needs, and, when the passkey wraps an existing key, that key as ciphertext. The passkey secret itself stays in your authenticator. |
| **Sidechain settings** | `chrome.storage.local` | Whether spends are on, and for each chain you have used, its identifier, the signer public key Podkey settled on the first time (the "pin") and when. |
| **Cached chain state** | `chrome.storage.local` | For each chain used, the block headers and checks already validated, so the next spend reads only newer blocks. Public chain data, no secrets. |

Turning sidechain spends off, or forgetting a chain, deletes its pin and cached
state.

There is **no telemetry, no tracking, no advertising identifiers, and no
remote logging.** Podkey collects none of your browsing history or page content.

## How your key is used

- **Signing** (NIP-07 `signEvent`, `nip44.encrypt/decrypt`) and **Solid
  authentication** (NIP-98) happen entirely inside the extension's background
  service worker. The raw private key is never exposed to web pages: only the
  resulting signature, ciphertext/plaintext, or `Authorization` header crosses
  to the page.
- A site you have not approved triggers a consent prompt on its first request.
  Closing the prompt, or a 60-second timeout, denies it.
- Apart from the opt-in sidechain feature below, Podkey makes **no network
  requests of its own.** A NIP-98 `Authorization` header is attached only to
  requests made by a site you have approved, to a server you have trusted or
  to one of the well-known Solid hosts (`solidcommunity.net`, `solid.social`,
  `inrupt.net`, `solidweb.org`), and only with auto-sign turned on; the data
  goes to that server, not to Podkey.
- The key stays unlocked until the browser closes or you lock it. If you turn
  on Auto-lock in the settings, it is also locked after 30 minutes without use
  and when the screen locks. Exporting it needs your passphrase again (or your passkey,
  if the key is derived from one). You can also turn
  Podkey off for a single site from the popup.

## Sidechain spends (opt-in)

Sidechain spends are **off by default**. A site can ask you to approve a
sidechain spend only after you turn them on in the popup's settings. While they are off, none of what follows happens.

When you review a spend, Podkey looks up the chain it belongs to. That is the
only time it opens connections of its own:

- **Public Nostr relays.** The spend window opens WebSocket connections to
  `wss://nos.lol`, `wss://relay.damus.io`, `wss://relay.primal.net`,
  `wss://nostr.mom` and `wss://nostr.oxtr.dev` and asks each for the chain's
  latest signed announcement (a Nostr event of kind 33333 tagged with the chain
  identifier), and for the profile names (kind 0 events) of the public keys the
  spend pays or involves, so the window can show a name instead of a bare key.
  Each relay learns your **IP address**, the **chain identifier** you are
  looking up, the **public keys under review**, and when.
- **The chain's mirror.** The announcement names a mirror URL. Podkey fetches
  `chain.json`, `blocks.json` and byte ranges of `blocks.dat` from it to check
  the chain before you sign. That host learns your **IP address**, which chain
  you are reading and the block ranges you ask for. The host is chosen by the
  chain's announcement, not by Podkey, so it differs from chain to chain.

These requests carry **no private key, no passphrase and no page content**.
Signing a spend happens on your device. If you approve one, the signed result
goes back to the page that asked, and any broadcast is that page's doing, not
Podkey's. Podkey runs the verification code it ships with; nothing is
downloaded and executed. Relays and mirrors are third parties with their own
policies, and Podkey cannot see or control what they keep.

## Viewing JSON pages (opt-in)

"View JSON pages" is **off by default**. When you switch it on in the popup's
settings, a page that is a JSON or JSON-LD response is drawn as a readable tree
by a viewer bundled with Podkey. The viewer works on the text your browser has
already loaded, on your device. It makes no network request, sends nothing
anywhere, stores nothing, and has no access to your key. The only thing kept is
the setting itself (on or off), in local storage.

The viewer shows an "Open in SolidOS" link. It is an ordinary link: nothing
happens unless you click it. If you do, a new tab opens the SolidOS data
browser at solidos.org with the address of the page you were viewing, so that
site sees that address, as any site you open a link to would.

## Permissions, and why they are needed

- **`storage`**: to keep the encrypted key, your public key, your trusted and
  disabled sites, passkey configuration and sidechain settings locally, as
  described above.
- **`scripting`**: to register the page scripts (the `window.nostr` provider and
  the NIP-98 helper) at run time, which is also how Podkey stays off sites you
  have disabled.
- **`idle`** and **`alarms`**: for the optional Auto-lock setting, which locks
  the key after 30 minutes without use and when the screen locks. They read no
  page or browsing data.
- **Host access (`<all_urls>`)**: Podkey is a NIP-07 signer, so it injects a
  `window.nostr` provider into pages and, for sites you have trusted, attaches
  NIP-98 auth to your own requests. This requires script access to the pages
  where you use a Nostr/Solid app. Podkey **does not read, collect, or transmit
  page content or browsing history**; host access is used solely to expose the
  signer and to intercept auth for origins you have explicitly approved.

## Data sharing and retention

- Podkey **does not sell or share** any data. There is no data broker, no
  third-party processor, and no off-device transfer of your key or activity. The
  only off-device requests are the opt-in relay and mirror lookups described
  above, made from your browser straight to those hosts.
- All data remains on your device until you delete it. **Removing the
  extension, or using "Forget key" in the popup, erases the stored vault, public
  key, and trusted sites.** Back up your private key before doing so. Without a
  backup it cannot be recovered.

## Your control

- Unlock / lock your key on demand from the popup.
- Review and revoke trusted sites at any time.
- Export your private key (after unlocking, and entering your passphrase) to back it up.
- Turn Podkey off for any site, and turn sidechain spends on or off.
- Forget the key entirely to start over.

## Contact

Podkey is open source under AGPL-3.0. Questions, issues, or security reports:
<https://github.com/JavaScriptSolidServer/podkey/issues>.

This policy may be updated as the extension evolves; the "Last updated" date
above reflects the current version. Material changes will be noted in the
project [CHANGELOG](CHANGELOG.md).
