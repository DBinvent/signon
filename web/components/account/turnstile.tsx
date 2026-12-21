// [turnstile] Cloudflare Turnstile's widget: the bot check of a sign-up, a sign-in or a password
// reset's mail.
//
// Generated file — the source of truth is
// ../../signon/web/components/account/turnstile.tsx. Edit it there and
// re-run `signon/web/sync.sh <this-app>`.
//
// Renders nothing when the site checks no bot (`GET /account/turnstile` answers no key): the form
// then sends no token and the server asks for none. With a key, the widget is rendered explicitly,
// its token handed to `onToken` (empty again when it expires or fails), and reset whenever
// `resetKey` changes - a token is good for one check, so the form bumps it after every try.

'use client'

import { useEffect, useRef, useState } from 'react'
import { account } from '@/lib/account-client'

type TurnstileApi = {
  render: (
    container: HTMLElement,
    options: {
      sitekey: string
      action: string
      callback: (token: string) => void
      'expired-callback'?: () => void
      'error-callback'?: () => void
    },
  ) => string
  reset: (widgetId: string) => void
  remove: (widgetId: string) => void
}

declare global {
  interface Window {
    turnstile?: TurnstileApi
  }
}

const SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'

let keyPromise: Promise<string | null> | null = null
let scriptPromise: Promise<void> | null = null

/**
 * The site's widget key, asked once per page load: three tries a second apart. An answer without one
 * is kept (the site checks no bot); a failure is not - the next form asks again - and counts as no key:
 * a site that does check bots then refuses the try with a message to reload, never lets it through.
 */
function siteKey(): Promise<string | null> {
  keyPromise ??= (async () => {
    for (let i = 0; i < 3; i++) {
      try {
        const r = await account.turnstileKey()
        return r.site_key ?? null
      } catch {
        await new Promise((ok) => setTimeout(ok, 1000))
      }
    }
    keyPromise = null
    return null
  })()
  return keyPromise
}

/** Turnstile's script, loaded once */
function loadScript(): Promise<void> {
  scriptPromise ??= new Promise((resolve, reject) => {
    if (window.turnstile) return resolve()
    const s = document.createElement('script')
    s.src = SCRIPT
    s.async = true
    s.defer = true
    s.onload = () => resolve()
    s.onerror = () => {
      scriptPromise = null
      reject(new Error('turnstile script'))
    }
    document.head.appendChild(s)
  })
  return scriptPromise
}

/**
 * Whether the site checks bots: `undefined` while asking, then the answer. A form waits for a token
 * only when this is `true`.
 */
export function useTurnstileOn(): boolean | undefined {
  const [on, setOn] = useState<boolean | undefined>(undefined)
  useEffect(() => {
    let live = true
    siteKey().then((k) => live && setOn(!!k))
    return () => {
      live = false
    }
  }, [])
  return on
}

export function Turnstile({
  action,
  onToken,
  resetKey,
}: {
  /** The surface: `signup`, `login` or `reset` - the server takes a token of its own surface only */
  action: 'signup' | 'login' | 'reset' | 'confirm'
  onToken: (token: string) => void
  /** Changed after each try: the widget is reset for a new token */
  resetKey: number
}) {
  const box = useRef<HTMLDivElement>(null)
  const widget = useRef<string | null>(null)
  const [failed, setFailed] = useState(false)
  // a new try at the script after it failed to load
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let live = true
    siteKey().then(async (key) => {
      if (!key || !live || !box.current || widget.current !== null) return
      try {
        await loadScript()
      } catch {
        if (live) setFailed(true)
        return
      }
      if (!live || !box.current || !window.turnstile) return
      widget.current = window.turnstile.render(box.current, {
        sitekey: key,
        action,
        callback: onToken,
        'expired-callback': () => onToken(''),
        'error-callback': () => onToken(''),
      })
    })
    return () => {
      live = false
      if (widget.current !== null && window.turnstile) window.turnstile.remove(widget.current)
      widget.current = null
    }
    // onToken is a state setter: stable
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [action, attempt])

  useEffect(() => {
    if (resetKey > 0 && widget.current !== null && window.turnstile) {
      window.turnstile.reset(widget.current)
      onToken('')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resetKey])

  if (failed) {
    return (
      <p className="text-sm text-destructive">
        The bot check could not load. Check your connection or an ad blocker, then{' '}
        <button
          type="button"
          className="underline"
          onClick={() => {
            setFailed(false)
            setAttempt((n) => n + 1)
          }}
        >
          try again
        </button>
        .
      </p>
    )
  }
  return <div ref={box} className="flex justify-center" />
}
