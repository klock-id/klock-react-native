import { createHash } from 'node:crypto'
import { Text } from 'react-native'
import { act, create, type ReactTestRenderer } from 'react-test-renderer'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { KlockUserInfo } from '../src/auth.js'
import { KlockNativeAuth } from '../src/auth.js'
import {
  KlockProvider,
  Protect,
  SignedIn,
  SignedOut,
  useAuth,
  useOrganization,
  useSession,
  useUser,
} from '../src/index.js'
import {
  ExpoSecureStoreAdapter,
  InMemoryStorageAdapter,
  SecureTokenStorage,
} from '../src/storage.js'

const { appListeners, secureStore, webBrowser, expoCrypto } = vi.hoisted(() => ({
  appListeners: [] as Array<(state: string) => void>,
  secureStore: {
    getItemAsync: vi.fn(async (): Promise<string | null> => null),
    setItemAsync: vi.fn(async () => undefined),
    deleteItemAsync: vi.fn(async () => undefined),
  },
  webBrowser: {
    openAuthSessionAsync: vi.fn(
      async (): Promise<{ type: 'dismiss' } | { type: 'success'; url: string }> => ({
        type: 'dismiss',
      }),
    ),
  },
  expoCrypto: {
    getRandomBytesAsync: vi.fn(async (size: number) => new Uint8Array(size).fill(7)),
    digestStringAsync: vi.fn(async (_algorithm: string, value: string) => {
      // vi.hoisted runs before static imports, so load Node crypto only on this fallback path.
      const { createHash } = await import('node:crypto')
      return createHash('sha256').update(value).digest('base64')
    }),
    CryptoDigestAlgorithm: { SHA256: 'SHA-256' },
    CryptoEncoding: { BASE64: 'base64' },
  },
}))
vi.mock('react-native', () => ({
  AppState: {
    addEventListener: (_event: string, callback: (state: string) => void) => {
      appListeners.push(callback)
      return { remove: vi.fn() }
    },
  },
  Linking: {
    addEventListener: () => ({ remove: vi.fn() }),
    getInitialURL: async () => null,
    openURL: vi.fn(),
  },
  Text: 'Text',
}))
vi.mock('expo-secure-store', () => secureStore)
vi.mock('expo-web-browser', () => webBrowser)
vi.mock('expo-crypto', () => expoCrypto)

afterEach(() => {
  appListeners.length = 0
  vi.restoreAllMocks()
})
const storage = () => new SecureTokenStorage(new InMemoryStorageAdapter())
const config = (
  tokens: SecureTokenStorage,
  fetch: typeof globalThis.fetch,
  extras: Partial<ConstructorParameters<typeof KlockNativeAuth>[0]> = {},
) => ({
  baseUrl: 'https://auth.example/t/default',
  clientId: 'mobile-client',
  redirectUri: 'klock://callback',
  storage: tokens,
  fetch,
  ...extras,
})
const session = { sub: 'user-1', email: 'user@example.com' }
function json(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('native adapters', () => {
  it('persists token data through the Expo SecureStore adapter', async () => {
    secureStore.getItemAsync.mockResolvedValue('stored')
    const adapter = new ExpoSecureStoreAdapter()
    expect(await adapter.getItem('key')).toBe('stored')
    await adapter.setItem('key', 'next')
    await adapter.removeItem('key')
    expect(secureStore.setItemAsync).toHaveBeenCalledWith('key', 'next')
    expect(secureStore.deleteItemAsync).toHaveBeenCalledWith('key')
  })

  it('uses the Expo browser session and returns its deep link result', async () => {
    webBrowser.openAuthSessionAsync.mockResolvedValue({
      type: 'success',
      url: 'klock://callback?code=a&state=b',
    })
    const auth = new KlockNativeAuth(config(storage(), vi.fn() as typeof globalThis.fetch))
    const callback = await auth.signInWithRedirect()
    expect(callback).toBe('klock://callback?code=a&state=b')
    expect(webBrowser.openAuthSessionAsync).toHaveBeenCalledWith(
      expect.stringContaining('/oauth2/authorize?'),
      'klock://callback',
    )
    auth.dispose()
  })
})

describe('native auth', () => {
  it('uses a stored S256 verifier and validates OAuth state during code exchange', async () => {
    const tokens = storage()
    let tokenBody = ''
    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/oauth2/token')) {
        tokenBody = String(init?.body)
        return json({ access_token: 'access', refresh_token: 'refresh', token_type: 'Bearer' })
      }
      return json(session)
    }) as typeof globalThis.fetch
    let authorization = ''
    const auth = new KlockNativeAuth(
      config(tokens, fetch, {
        openAuthSession: async (url) => {
          authorization = url
          return null
        },
      }),
    )
    await auth.signInWithRedirect()
    const authorize = new URL(authorization)
    const verifier = await tokens.getAuxiliary('klock.pkce.verifier')
    expect(authorize.searchParams.get('code_challenge_method')).toBe('S256')
    expect(authorize.searchParams.get('scope')?.split(' ')).toEqual(['openid', 'offline_access'])
    expect(authorize.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    const pendingValue = await tokens.getAuxiliary('klock.pkce.verifier')
    if (pendingValue === null) throw new Error('PKCE verifier was not persisted')
    const pending = JSON.parse(pendingValue) as { verifier: string; state: string }
    const challenge = createHash('sha256').update(pending.verifier).digest('base64url')
    expect(authorize.searchParams.get('code_challenge')).toBe(challenge)
    const state = authorize.searchParams.get('state')
    await expect(
      auth.exchangeCodeForTokens(`klock://callback?code=one&state=wrong`),
    ).rejects.toThrow('state mismatch')
    await auth.signInWithRedirect()
    authorization = authorization || ''
    const next = new URL(authorization)
    await auth.exchangeCodeForTokens(
      `klock://callback?code=one&state=${next.searchParams.get('state')}`,
    )
    expect(tokenBody).toContain('grant_type=authorization_code')
    expect(tokenBody).toContain('code_verifier=')
    expect(await tokens.read()).toEqual({ accessToken: 'access', refreshToken: 'refresh' })
    expect(verifier).not.toBeNull()
    expect(state).toBeTruthy()
    auth.dispose()
  })

  it('persists rotated refresh credentials and shares concurrent refresh requests', async () => {
    const tokens = storage()
    await tokens.write({ accessToken: 'expired', refreshToken: 'old-refresh' })
    let refreshes = 0
    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/oauth2/userinfo'))
        return init?.headers &&
          new Headers(init.headers).get('Authorization') === 'Bearer new-access'
          ? json(session)
          : json({}, 401)
      if (String(input).endsWith('/oauth2/token')) {
        refreshes++
        await new Promise((resolve) => setTimeout(resolve, 0))
        return json({
          access_token: 'new-access',
          refresh_token: 'new-refresh',
          token_type: 'Bearer',
        })
      }
      return json({})
    }) as typeof globalThis.fetch
    const auth = new KlockNativeAuth(config(tokens, fetch))
    const [one, two] = await Promise.all([auth.restore(), auth.revalidate()])
    expect(one).toEqual(session)
    expect(two).toEqual(session)
    expect(refreshes).toBe(1)
    expect(await tokens.read()).toEqual({ accessToken: 'new-access', refreshToken: 'new-refresh' })
    auth.dispose()
  })

  it('restores sessions through OAuth userinfo with the OAuth bearer token', async () => {
    const tokens = storage()
    await tokens.write({ accessToken: 'oidc-access', refreshToken: 'refresh' })
    const fetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers)
      expect(headers.get('Authorization')).toBe('Bearer oidc-access')
      expect(headers.get('X-Klock-SDK')).toBe('@klock-id/react-native/0.2.0')
      return json(session)
    }) as typeof globalThis.fetch
    const auth = new KlockNativeAuth(config(tokens, fetch))
    expect(await auth.restore()).toEqual(session)
    expect(fetch).toHaveBeenCalledWith(
      'https://auth.example/t/default/oauth2/userinfo',
      expect.any(Object),
    )
    auth.dispose()
  })

  it('revalidates when the application returns to foreground', async () => {
    const tokens = storage()
    await tokens.write({ accessToken: 'active', refreshToken: 'refresh' })
    const fetch = vi.fn(async () => json(session)) as typeof globalThis.fetch
    const auth = new KlockNativeAuth(config(tokens, fetch))
    await act(async () => {
      appListeners.at(-1)?.('active')
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    expect(fetch).toHaveBeenCalledWith(
      expect.stringContaining('/oauth2/userinfo'),
      expect.objectContaining({ headers: expect.any(Headers) }),
    )
    expect(auth.getSnapshot().user).toEqual(session)
    auth.dispose()
  })

  it('updates auth hooks and SignedIn/SignedOut on session transitions', async () => {
    const tokens = storage()
    const fetch = vi.fn(async () => json(session)) as typeof globalThis.fetch
    let reload: (() => Promise<KlockUserInfo | null>) | undefined
    let signOut: (() => Promise<void>) | undefined
    let exchange: ((callbackUrl: string) => Promise<KlockUserInfo>) | undefined
    let user: KlockUserInfo | null = null
    let authenticated = false
    let organizationSupported = true
    let organizationLimitation = ''
    // biome-ignore lint/correctness/noComponentHookFactories: this test captures state for assertions
    function Probe() {
      const auth = useAuth()
      reload = auth.reload
      signOut = auth.signOut
      exchange = auth.exchangeCodeForTokens
      user = useUser()
      authenticated = useSession().isAuthenticated
      const organization = useOrganization()
      organizationSupported = organization.supported
      organizationLimitation = organization.limitation
      return (
        <>
          <SignedIn>
            <Text>inside</Text>
          </SignedIn>
          <SignedOut>
            <Text>outside</Text>
          </SignedOut>
        </>
      )
    }
    let renderer: ReactTestRenderer | undefined
    await act(async () => {
      renderer = create(
        <KlockProvider config={config(tokens, fetch)}>
          <Probe />
        </KlockProvider>,
      )
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    const mounted = () => {
      if (!renderer) throw new Error('Provider did not render')
      return renderer
    }
    expect(authenticated).toBe(false)
    expect(organizationSupported).toBe(false)
    expect(organizationLimitation).toContain('requires a Core session token')
    await act(async () => {
      await exchange?.('klock://callback?code=unused&state=unused').catch(() => undefined)
    })
    expect(user).toBeNull()
    expect(mounted().root.findByType(Text).children).toEqual(['outside'])
    await act(async () => {
      await tokens.write({ accessToken: 'active', refreshToken: 'refresh' })
      await reload?.()
    })
    expect(user).toEqual(session)
    expect(mounted().root.findByType(Text).children).toEqual(['inside'])
    await act(async () => {
      await signOut?.()
    })
    expect(mounted().root.findByType(Text).children).toEqual(['outside'])
    await act(async () => mounted().unmount())
  })

  it('supports verifyMfa, authorizedFetch 401 rotation, email passwordless, profile/sessions, and Protect', async () => {
    const tokens = new SecureTokenStorage(new InMemoryStorageAdapter())
    const seenCsrf: Array<{ url: string; csrf: string | null }> = []
    const fetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const headers = new Headers(init?.headers)
      if (url.endsWith('/auth/mfa/verify')) {
        return json({ accessToken: 'mfa-acc', refreshToken: 'mfa-ref', csrfToken: 'csrf-1' })
      }
      if (url.endsWith('/auth/passwordless/start')) {
        return json({ challengeId: 'ch-email-1' })
      }
      if (url.endsWith('/auth/passwordless/verify')) {
        return json({ mfaTicket: 'mfa-ticket-2' }, 202)
      }
      if (url.endsWith('/auth/brokers')) {
        return json({ smsEnabled: true, brokers: [{ slug: 'google', name: 'Google' }] })
      }
      if (url.endsWith('/auth/session/me')) {
        return json({
          id: 'user-1',
          email: 'user@example.com',
          tenant: 'default',
          permissions: ['billing.read'],
          roles: ['admin'],
          authTime: 1,
          amr: ['pwd', 'totp'],
        })
      }
      if (url.endsWith('/auth/session/refresh')) {
        seenCsrf.push({ url, csrf: headers.get('X-CSRF-Token') })
        return json({
          accessToken: 'rotated-acc',
          refreshToken: 'rotated-ref',
          csrfToken: 'csrf-2',
        })
      }
      if (url.endsWith('/api/v1/orders')) {
        if (headers.get('Authorization') === 'Bearer mfa-acc')
          return json({ error: 'expired' }, 401)
        if (headers.get('Authorization') === 'Bearer rotated-acc') return json({ ok: true })
        return json({ error: 'bad' }, 403)
      }
      if (url.endsWith('/auth/account/profile')) {
        seenCsrf.push({ url, csrf: headers.get('X-CSRF-Token') })
        return json({
          id: 'user-1',
          email: 'ada@example.test',
          tenant: 'acme',
          roles: [],
          permissions: [],
          authTime: 1,
          amr: [],
          name: 'Ada',
        })
      }
      if (url.endsWith('/auth/sessions')) {
        return json([
          {
            id: 's1',
            amr: ['pwd'],
            createdAt: '2026-01-01',
            authTime: '2026-01-01',
            current: true,
          },
        ])
      }
      if (url.endsWith('/auth/sessions/s1') && init?.method === 'DELETE') {
        seenCsrf.push({ url, csrf: headers.get('X-CSRF-Token') })
        return new Response(null, { status: 204 })
      }
      throw new Error(`Unexpected URL ${url}`)
    }

    const client = new KlockNativeAuth(config(tokens, fetch))
    const challenge = await client.startEmailPasswordless('ada@example.test', 'otp')
    expect(challenge.challengeId).toBe('ch-email-1')

    const step1 = await client.verifyEmailPasswordless('ch-email-1', '123456')
    expect(step1).toEqual({ status: 'mfa_required', mfaTicket: 'mfa-ticket-2' })

    const signedIn = await client.verifyMfa('mfa-ticket-2', '654321')
    expect(signedIn.email).toBe('user@example.com')
    expect(signedIn.sub).toBe('user-1')

    const apiRes = await client.authorizedFetch('https://auth.example/t/default/api/v1/orders')
    expect(apiRes.status).toBe(200)
    expect(await apiRes.json()).toEqual({ ok: true })

    const brokers = await client.listBrokers()
    expect(brokers.brokers[0]?.slug).toBe('google')

    const updated = await client.updateProfile({ name: 'Ada' })
    expect(updated.name).toBe('Ada')

    const sessions = await client.listSessions()
    expect(sessions[0]?.id).toBe('s1')
    await client.revokeSession('s1')

    expect(seenCsrf).toEqual([
      { url: 'https://auth.example/t/default/auth/session/refresh', csrf: 'csrf-1' },
      { url: 'https://auth.example/t/default/auth/account/profile', csrf: 'csrf-2' },
      { url: 'https://auth.example/t/default/auth/sessions/s1', csrf: 'csrf-2' },
    ])

    let renderer: ReactTestRenderer | undefined
    await act(async () => {
      renderer = create(
        <KlockProvider config={config(tokens, fetch)}>
          <Protect permission="billing.read" fallback={<Text>denied</Text>}>
            <Text>allowed</Text>
          </Protect>
        </KlockProvider>,
      )
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    expect(renderer?.root.findByType(Text).children).toEqual(['allowed'])
    await act(async () => renderer?.unmount())
    client.dispose()
  })

  it('never reuses a prior user refreshToken on fresh sign-in and supports access-token-only sessions (P1-1, P1-2)', async () => {
    const tokens = storage()
    await tokens.write({ accessToken: 'old-user-access', refreshToken: 'old-user-refresh' })
    const calls: string[] = []
    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      calls.push(url)
      if (url.endsWith('/auth/passwordless/sms/verify')) {
        // Cookie-mode response without refreshToken
        return json({ accessToken: 'new-user-access', csrfToken: 'new-csrf' })
      }
      if (url.endsWith('/auth/session/me')) {
        expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer new-user-access')
        return json({ id: 'user-2', email: 'new@example.com', tenant: 'default' })
      }
      if (url.endsWith('/auth/session/signout')) {
        expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('new-csrf')
        return new Response(null, { status: 204 })
      }
      throw new Error(`Unexpected URL ${url}`)
    }) as typeof globalThis.fetch

    const auth = new KlockNativeAuth(config(tokens, fetch))
    const result = await auth.verifySmsPasswordless('ch-1', '123456')
    expect(result).toEqual({
      status: 'signed_in',
      user: { id: 'user-2', sub: 'user-2', email: 'new@example.com', tenant: 'default' },
    })
    expect(await tokens.read()).toEqual({
      accessToken: 'new-user-access',
      csrfToken: 'new-csrf',
      tokenKind: 'session',
    })
    expect(calls).not.toContain('https://auth.example/t/default/oauth2/userinfo')

    await auth.signOut()
    expect(calls).toContain('https://auth.example/t/default/auth/session/signout')
    expect(await tokens.read()).toBeNull()
    auth.dispose()
  })

  it('preserves stored tokens on transient network/5xx errors during revalidate and clears on definitive auth failure (P1-3, P2-16)', async () => {
    const tokens = storage()
    await tokens.write({ accessToken: 'active', refreshToken: 'refresh' })
    let mode: 'ok' | 'network' | '503' | '401_503' | '401_invalid_grant' = 'ok'
    const fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/oauth2/userinfo')) {
        if (mode === 'ok') return json(session)
        if (mode === 'network') throw new TypeError('Network request failed')
        if (mode === '503') return json({ message: 'unavailable' }, 503)
        return json({ error: 'invalid_token' }, 401)
      }
      if (url.endsWith('/oauth2/token')) {
        if (mode === '401_503') return json({ message: 'upstream down' }, 503)
        return json({ error: 'invalid_grant' }, 400)
      }
      throw new Error(`Unexpected URL ${url}`)
    }) as typeof globalThis.fetch

    const auth = new KlockNativeAuth(config(tokens, fetch))
    expect(await auth.restore()).toEqual(session)

    mode = 'network'
    expect(await auth.revalidate()).toEqual(session)
    expect(await tokens.read()).toEqual({ accessToken: 'active', refreshToken: 'refresh' })
    expect(auth.getSnapshot().user).toEqual(session)

    mode = '503'
    expect(await auth.revalidate()).toEqual(session)
    expect(await tokens.read()).toEqual({ accessToken: 'active', refreshToken: 'refresh' })

    mode = '401_503'
    expect(await auth.revalidate()).toEqual(session)
    expect(await tokens.read()).toEqual({ accessToken: 'active', refreshToken: 'refresh' })

    // Definitive auth failure during restore() clears stale tokens
    mode = '401_invalid_grant'
    expect(await auth.restore()).toBeNull()
    expect(await tokens.read()).toBeNull()
    expect(auth.getSnapshot().user).toBeNull()
    auth.dispose()
  })

  it('rejects external URLs in authorizedFetch and buffers stream bodies for 401 retry (P1-10, P2-32)', async () => {
    const tokens = storage()
    await tokens.write({ accessToken: 'expired', refreshToken: 'refresh' })
    const bodies: string[] = []
    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.endsWith('/oauth2/token')) {
        return json({ access_token: 'fresh', refresh_token: 'refresh-2', token_type: 'Bearer' })
      }
      if (url === 'https://auth.example/t/default/api/v1/items') {
        const headers = new Headers(init?.headers)
        const text = await new Response(init?.body ?? null).text()
        bodies.push(text)
        if (headers.get('Authorization') === 'Bearer expired') return json({}, 401)
        return json({ echoed: text })
      }
      throw new Error(`Unexpected URL ${url}`)
    }) as typeof globalThis.fetch

    const auth = new KlockNativeAuth(config(tokens, fetch))
    await expect(auth.authorizedFetch('https://evil.example/t/default/steal')).rejects.toThrow(
      'configured baseUrl',
    )
    await expect(
      auth.authorizedFetch('https://auth.example/t/default2/api/v1/items'),
    ).rejects.toThrow('configured baseUrl')
    await expect(
      auth.authorizedFetch('https://auth.example/t/default/../other/api/v1/items'),
    ).rejects.toThrow('configured baseUrl')
    expect(fetch).not.toHaveBeenCalled()

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"hello":"world"}'))
        controller.close()
      },
    })
    const res = await auth.authorizedFetch('https://auth.example/t/default/api/v1/items', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: stream,
    })
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ echoed: '{"hello":"world"}' })
    expect(bodies).toEqual(['{"hello":"world"}', '{"hello":"world"}'])
    auth.dispose()
  })

  it('validates OAuth state before deleting the stored PKCE verifier (P2-15)', async () => {
    const tokens = storage()
    const fetch = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/oauth2/token')) {
        return json({ access_token: 'access', refresh_token: 'refresh', token_type: 'Bearer' })
      }
      return json(session)
    }) as typeof globalThis.fetch
    let authorization = ''
    const auth = new KlockNativeAuth(
      config(tokens, fetch, {
        openAuthSession: async (url) => {
          authorization = url
          return null
        },
      }),
    )
    await auth.signInWithRedirect()
    const validState = new URL(authorization).searchParams.get('state')

    await expect(
      auth.exchangeCodeForTokens('klock://callback?code=bad&state=wrong'),
    ).rejects.toThrow('state mismatch')
    // Stored verifier must still exist after a mismatched state callback
    expect(await tokens.getAuxiliary('klock.pkce.verifier')).not.toBeNull()

    // Completing with the legitimate state succeeds without restarting authorization
    const user = await auth.exchangeCodeForTokens(`klock://callback?code=ok&state=${validState}`)
    expect(user).toEqual(session)
    expect(await tokens.getAuxiliary('klock.pkce.verifier')).toBeNull()
    auth.dispose()
  })

  it('memoizes KlockProvider client and context across inline config object re-renders (P2-24)', async () => {
    const tokens = storage()
    await tokens.write({ accessToken: 'active', refreshToken: 'refresh' })
    const fetchSpy = vi.fn(async () => json(session))
    const fetch = fetchSpy as typeof globalThis.fetch
    const seenClients: KlockNativeAuth[] = []
    const seenValues: unknown[] = []

    // biome-ignore lint/correctness/noComponentHookFactories: test probe captures auth context identity
    function Probe() {
      const auth = useAuth()
      seenClients.push(auth.client)
      seenValues.push(auth)
      return <Text>{String(auth.user?.email ?? 'none')}</Text>
    }

    let renderer: ReactTestRenderer | undefined
    await act(async () => {
      renderer = create(
        <KlockProvider config={config(tokens, fetch, { scopes: ['profile'] })}>
          <Probe />
        </KlockProvider>,
      )
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    const callsAfterMount = fetchSpy.mock.calls.length
    const stableClient = seenClients.at(-1)
    const stableValue = seenValues.at(-1)

    await act(async () => {
      renderer?.update(
        <KlockProvider config={config(tokens, fetch, { scopes: ['profile'] })}>
          <Probe />
        </KlockProvider>,
      )
      await new Promise((resolve) => setTimeout(resolve, 0))
    })

    expect(seenClients.at(-1)).toBe(stableClient)
    expect(seenValues.at(-1)).toBe(stableValue)
    expect(fetchSpy.mock.calls.length).toBe(callsAfterMount)
    await act(async () => renderer?.unmount())
  })
})
