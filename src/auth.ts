import type { paths } from '@klock-id/js'
import { AppState, Linking } from 'react-native'
import type { SecureTokenStorage, StoredTokens } from './storage.js'

export type KlockUserInfo =
  paths['/oauth2/userinfo']['get']['responses'][200]['content']['application/json'] & {
    sub: string
  }

export type OAuthTokens = {
  access_token: string
  refresh_token?: string
  token_type: string
  expires_in?: number
  scope?: string
}
export type AuthConfig = {
  baseUrl: string
  clientId: string
  redirectUri: string
  scopes?: string[]
  storage: SecureTokenStorage
  fetch?: typeof fetch
  openAuthSession?: (url: string, redirectUri: string) => Promise<string | null>
}
export type AuthState = { user: KlockUserInfo | null; isLoading: boolean; error: Error | null }
export type SsoDiscovery = {
  matched: boolean
  provider?: string
  slug?: string
  name?: string
  protocol?: string
  startUrl?: string
}
export type SmsChallenge = { challengeId: string }
export type SmsVerifyResult =
  { status: 'signed_in'; user: KlockUserInfo } | { status: 'mfa_required'; mfaTicket: string }
export type LinkAccountInput = {
  linkToken?: string
  provider?: string
  providerSub?: string
  email?: string
  emailVerified?: boolean
  name?: string
  groups?: string[]
}
export type AuthBrokers = {
  smsEnabled?: boolean
  passkeyUrl?: string
  brokers: Array<{ slug: string; name: string; protocol?: string }>
}
export type OwnSession = {
  id: string
  amr: string[]
  createdAt: string
  authTime: string
  current: boolean
  device?: string
  lastActiveAt?: string
}
export type UserProfile = {
  id: string
  email: string
  tenant: string
  roles: string[]
  permissions: string[]
  authTime: number
  amr: string[]
  orgId?: string | null
  name?: string
  firstName?: string
  lastName?: string
  picture?: string
}
export type UpdateProfileInput = {
  name?: string
  firstName?: string
  lastName?: string
  picture?: string
}
export type EmailPasswordlessMethod = 'otp' | 'magic_link'
export type EmailChallenge = { challengeId: string }
const SDK_HEADER = '@klock-id/react-native/0.2.0'
const VERIFIER_KEY = 'klock.pkce.verifier'

class AuthHttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message)
    this.name = 'AuthHttpError'
  }
}

type RotationOutcome =
  | { status: 'rotated'; tokens: StoredTokens }
  | { status: 'auth_failed'; error: Error }
  | { status: 'transient_error'; error: Error }

function isDefinitiveAuthError(cause: unknown): boolean {
  if (!(cause instanceof AuthHttpError)) return false
  if (cause.status === 401) return true
  return cause.status === 400 && (cause.code === 'invalid_grant' || cause.code === 'invalid_token')
}

function isStateChangingMethod(method: string): boolean {
  return !/^(GET|HEAD|OPTIONS)$/i.test(method)
}

function isReadableStreamLike(value: unknown): value is ReadableStream<Uint8Array> {
  return (
    typeof value === 'object' &&
    value !== null &&
    'getReader' in value &&
    typeof (value as { getReader?: unknown }).getReader === 'function'
  )
}

async function randomVerifier(): Promise<string> {
  let bytes: Uint8Array
  if (globalThis.crypto?.getRandomValues) {
    bytes = globalThis.crypto.getRandomValues(new Uint8Array(32))
  } else {
    // Expo Crypto is optional and only loaded on runtimes without Web Crypto.
    const expoCrypto = await import('expo-crypto')
    bytes = await expoCrypto.getRandomBytesAsync(32)
  }
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function base64Url(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  let encoded = ''
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index] ?? 0
    const second = bytes[index + 1]
    const third = bytes[index + 2]
    encoded += alphabet[first >> 2]
    encoded += alphabet[((first & 3) << 4) | ((second ?? 0) >> 4)]
    encoded += second === undefined ? '=' : alphabet[((second & 15) << 2) | ((third ?? 0) >> 6)]
    encoded += third === undefined ? '=' : alphabet[third & 63]
  }
  return encoded.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

async function challengeFor(verifier: string): Promise<string> {
  if (globalThis.crypto?.subtle) {
    const digest = await globalThis.crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(verifier),
    )
    return base64Url(new Uint8Array(digest))
  }
  // Expo Crypto is optional and only loaded on runtimes without Web Crypto.
  const expoCrypto = await import('expo-crypto')
  const encoded = await expoCrypto.digestStringAsync(
    expoCrypto.CryptoDigestAlgorithm.SHA256,
    verifier,
    { encoding: expoCrypto.CryptoEncoding.BASE64 },
  )
  return encoded.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export class KlockNativeAuth {
  private readonly fetcher: typeof fetch
  private rotation: Promise<RotationOutcome> | undefined
  private pendingCallback: { url: string; promise: Promise<KlockUserInfo> } | undefined
  private completedCallback: { url: string; user: KlockUserInfo } | undefined
  private readonly listeners = new Set<(state: AuthState) => void>()
  private state: AuthState = { user: null, isLoading: true, error: null }
  private readonly appStateSubscription: { remove(): void }

  constructor(readonly config: AuthConfig) {
    this.fetcher = config.fetch ?? globalThis.fetch.bind(globalThis)
    this.appStateSubscription = AppState.addEventListener('change', (next) => {
      if (next === 'active') void this.revalidate().catch((cause) => this.reportError(cause))
    })
  }

  getSnapshot = () => this.state
  subscribe = (listener: (state: AuthState) => void) => {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }
  dispose() {
    this.appStateSubscription.remove()
    this.listeners.clear()
  }

  reportError(cause: unknown) {
    const error = cause instanceof Error ? cause : new Error(String(cause))
    this.publish({ ...this.state, isLoading: false, error })
  }

  private publish(state: AuthState) {
    this.state = state
    for (const listener of this.listeners) listener(state)
  }

  private url(path: string) {
    return `${this.config.baseUrl.replace(/\/+$/, '')}${path}`
  }

  private isAllowedTargetUrl(input: RequestInfo | URL): boolean {
    let base: URL
    let target: URL
    try {
      base = new URL(this.config.baseUrl)
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      target = new URL(raw)
    } catch {
      return false
    }
    if (target.origin !== base.origin) return false
    const basePath = base.pathname.replace(/\/+$/, '')
    if (basePath === '') return true
    return target.pathname === basePath || target.pathname.startsWith(`${basePath}/`)
  }

  private headers(accessToken?: string, csrfToken?: string) {
    const headers = new Headers({ 'X-Klock-SDK': SDK_HEADER })
    if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`)
    if (csrfToken) headers.set('X-CSRF-Token', csrfToken)
    return headers
  }

  private async jsonRequest(
    path: string,
    method: string,
    body: unknown,
    accessToken?: string,
    csrfToken?: string,
  ): Promise<Response> {
    const headers = this.headers(accessToken, isStateChangingMethod(method) ? csrfToken : undefined)
    headers.set('Content-Type', 'application/json')
    headers.set('Accept', 'application/json')
    const init: RequestInit = { method, headers }
    if (body !== undefined) init.body = JSON.stringify(body)
    return this.fetcher(this.url(path), init)
  }

  private async errorInfo(
    response: Response,
    fallback: string,
  ): Promise<{ message: string; code?: string }> {
    try {
      const payload: unknown = await response.json()
      if (typeof payload === 'object' && payload !== null) {
        const record = payload as Record<string, unknown>
        const message = typeof record.message === 'string' ? record.message : fallback
        const code =
          typeof record.error === 'string'
            ? record.error
            : typeof record.code === 'string'
              ? record.code
              : undefined
        return code !== undefined ? { message, code } : { message }
      }
    } catch {
      // Ignore non-JSON error bodies.
    }
    return { message: fallback }
  }

  private async errorMessage(response: Response, fallback: string): Promise<string> {
    return (await this.errorInfo(response, fallback)).message
  }

  private extractSessionTokens(
    body: Record<string, unknown>,
    missingMessage: string,
  ): StoredTokens {
    if (typeof body.accessToken !== 'string' || body.accessToken === '') {
      throw new Error(missingMessage)
    }
    const next: StoredTokens = {
      accessToken: body.accessToken,
      tokenKind: 'session',
    }
    if (typeof body.refreshToken === 'string' && body.refreshToken !== '') {
      next.refreshToken = body.refreshToken
    }
    if (typeof body.csrfToken === 'string' && body.csrfToken !== '') {
      next.csrfToken = body.csrfToken
    }
    return next
  }

  private async completeSessionSignIn(
    body: Record<string, unknown>,
    missingMessage: string,
  ): Promise<KlockUserInfo> {
    const sessionTokens = this.extractSessionTokens(body, missingMessage)
    this.completedCallback = undefined
    // Never reuse any prior user's refresh token or CSRF proof on a fresh sign-in.
    await this.config.storage.write(sessionTokens)
    const user = await this.loadSessionUserInfo(sessionTokens.accessToken)
    this.publish({ user, isLoading: false, error: null })
    return user
  }

  async discoverSso(email: string): Promise<SsoDiscovery> {
    const response = await this.jsonRequest('/auth/discover', 'POST', { email })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `SSO discovery failed (${response.status})`),
      )
    return (await response.json()) as SsoDiscovery
  }

  async startSmsPasswordless(phone: string): Promise<SmsChallenge> {
    const response = await this.jsonRequest('/auth/passwordless/sms/start', 'POST', { phone })
    if (!response.ok)
      throw new Error(await this.errorMessage(response, `SMS sign-in failed (${response.status})`))
    return (await response.json()) as SmsChallenge
  }

  async verifySmsPasswordless(challengeId: string, code: string): Promise<SmsVerifyResult> {
    const response = await this.jsonRequest('/auth/passwordless/sms/verify', 'POST', {
      challengeId,
      code,
    })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `SMS verification failed (${response.status})`),
      )
    const body = (await response.json()) as Record<string, unknown>
    if (response.status === 202 && typeof body.mfaTicket === 'string')
      return { status: 'mfa_required', mfaTicket: body.mfaTicket }
    const user = await this.completeSessionSignIn(body, 'Sign-in response did not include a token')
    return { status: 'signed_in', user }
  }

  async linkAccount(input: LinkAccountInput): Promise<void> {
    const stored = await this.config.storage.read()
    if (!stored) throw new Error('Authentication required to link an account')
    const response = await this.authorizedFetch(this.url('/auth/account/link'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(input),
    })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Account linking failed (${response.status})`),
      )
  }

  async unlinkAccount(provider: string): Promise<void> {
    const stored = await this.config.storage.read()
    if (!stored) throw new Error('Authentication required to unlink an account')
    const response = await this.authorizedFetch(
      this.url(`/auth/account/link/${encodeURIComponent(provider)}`),
      {
        method: 'DELETE',
        headers: { Accept: 'application/json' },
      },
    )
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Account unlink failed (${response.status})`),
      )
  }

  async verifyMfa(mfaTicket: string, code: string): Promise<KlockUserInfo> {
    const response = await this.jsonRequest('/auth/mfa/verify', 'POST', { mfaTicket, code })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `MFA verification failed (${response.status})`),
      )
    const body = (await response.json()) as Record<string, unknown>
    return this.completeSessionSignIn(body, 'MFA verification response did not include a token')
  }

  async authorizedFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
    if (!this.isAllowedTargetUrl(input)) {
      throw new Error('authorizedFetch target URL must match the configured baseUrl')
    }

    const targetUrl: string | URL = input instanceof Request ? input.url : input
    const method = init.method ?? (input instanceof Request ? input.method : 'GET')
    const baseHeaders = new Headers(input instanceof Request ? input.headers : undefined)
    if (init.headers) {
      new Headers(init.headers).forEach((value: string, key: string) => {
        baseHeaders.set(key, value)
      })
    }
    const callerSuppliedAuth = baseHeaders.has('Authorization')
    const callerSuppliedCsrf = baseHeaders.has('X-CSRF-Token')

    // Buffer non-replayable bodies before the first attempt so a 401 retry can replay intact.
    let replayableBody: BodyInit | null | undefined = init.body
    if (replayableBody === undefined && input instanceof Request && input.body !== null) {
      replayableBody = await input.clone().arrayBuffer()
    } else if (isReadableStreamLike(replayableBody)) {
      replayableBody = await new Response(replayableBody).arrayBuffer()
    }

    const stored = await this.config.storage.read()
    const buildHeaders = (tokens: StoredTokens | null) => {
      const headers = new Headers(baseHeaders)
      if (!headers.has('X-Klock-SDK')) headers.set('X-Klock-SDK', SDK_HEADER)
      if (tokens?.accessToken && !callerSuppliedAuth) {
        headers.set('Authorization', `Bearer ${tokens.accessToken}`)
      }
      if (tokens?.csrfToken && isStateChangingMethod(method) && !callerSuppliedCsrf) {
        headers.set('X-CSRF-Token', tokens.csrfToken)
      }
      return headers
    }

    const buildInit = (tokens: StoredTokens | null): RequestInit => {
      const nextInit: RequestInit = {
        ...init,
        method,
        headers: buildHeaders(tokens),
      }
      if (replayableBody !== undefined) {
        nextInit.body = replayableBody
      }
      return nextInit
    }

    const response = await this.fetcher(targetUrl, buildInit(stored))
    if (response.status !== 401 || !stored) return response
    const rotation = await this.rotateResult()
    if (rotation.status !== 'rotated') return response
    if (!this.isAllowedTargetUrl(targetUrl)) {
      throw new Error('authorizedFetch target URL must match the configured baseUrl')
    }
    return this.fetcher(targetUrl, buildInit(rotation.tokens))
  }

  async listBrokers(): Promise<AuthBrokers> {
    const response = await this.fetcher(this.url('/auth/brokers'), { headers: this.headers() })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Failed to load auth brokers (${response.status})`),
      )
    return (await response.json()) as AuthBrokers
  }

  async startEmailPasswordless(
    email: string,
    method: EmailPasswordlessMethod = 'otp',
  ): Promise<EmailChallenge> {
    const response = await this.jsonRequest('/auth/passwordless/start', 'POST', { email, method })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Email sign-in failed (${response.status})`),
      )
    return (await response.json()) as EmailChallenge
  }

  async verifyEmailPasswordless(challengeId: string, code: string): Promise<SmsVerifyResult> {
    const response = await this.jsonRequest('/auth/passwordless/verify', 'POST', {
      challengeId,
      code,
    })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Email verification failed (${response.status})`),
      )
    const body = (await response.json()) as Record<string, unknown>
    if (response.status === 202 && typeof body.mfaTicket === 'string')
      return { status: 'mfa_required', mfaTicket: body.mfaTicket }
    const user = await this.completeSessionSignIn(body, 'Sign-in response did not include a token')
    return { status: 'signed_in', user }
  }

  async getProfile(): Promise<UserProfile> {
    const response = await this.authorizedFetch(this.url('/auth/session/me'), {
      headers: { Accept: 'application/json' },
    })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Failed to load profile (${response.status})`),
      )
    return (await response.json()) as UserProfile
  }

  async updateProfile(input: UpdateProfileInput): Promise<UserProfile> {
    const response = await this.authorizedFetch(this.url('/auth/account/profile'), {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(input),
    })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Failed to update profile (${response.status})`),
      )
    return (await response.json()) as UserProfile
  }

  async listSessions(): Promise<OwnSession[]> {
    const response = await this.authorizedFetch(this.url('/auth/sessions'), {
      headers: { Accept: 'application/json' },
    })
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Failed to list sessions (${response.status})`),
      )
    return (await response.json()) as OwnSession[]
  }

  async revokeSession(sessionId: string): Promise<void> {
    const response = await this.authorizedFetch(
      this.url(`/auth/sessions/${encodeURIComponent(sessionId)}`),
      { method: 'DELETE' },
    )
    if (!response.ok)
      throw new Error(
        await this.errorMessage(response, `Failed to revoke session (${response.status})`),
      )
  }

  async signInWithRedirect(): Promise<string | null> {
    const verifier = await randomVerifier()
    const state = await randomVerifier()
    await this.config.storage.setAuxiliary(VERIFIER_KEY, JSON.stringify({ verifier, state }))
    const query = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      response_type: 'code',
      scope: [...new Set(['openid', 'offline_access', ...(this.config.scopes ?? [])])].join(' '),
      state,
      code_challenge: await challengeFor(verifier),
      code_challenge_method: 'S256',
    })
    const authUrl = `${this.url('/oauth2/authorize')}?${query}`
    if (this.config.openAuthSession)
      return this.config.openAuthSession(authUrl, this.config.redirectUri)
    // Expo browser is optional; dynamically loaded so core SDK users need no Expo dependency.
    try {
      const browser = await import('expo-web-browser')
      const result = await browser.openAuthSessionAsync(authUrl, this.config.redirectUri)
      if (result.type === 'success') return result.url
      return null
    } catch (error) {
      if (error instanceof Error && /Cannot find module|Cannot find package/.test(error.message)) {
        await Linking.openURL(authUrl)
        return null
      }
      throw error
    }
  }

  exchangeCodeForTokens(callbackUrl: string): Promise<KlockUserInfo> {
    if (this.completedCallback?.url === callbackUrl)
      return Promise.resolve(this.completedCallback.user)
    if (this.pendingCallback) {
      if (this.pendingCallback.url === callbackUrl) return this.pendingCallback.promise
      return Promise.reject(new Error('An OAuth callback exchange is already in progress'))
    }
    const promise = this.consumeAuthorizationCode(callbackUrl)
      .then((user) => {
        this.completedCallback = { url: callbackUrl, user }
        return user
      })
      .finally(() => {
        if (this.pendingCallback?.promise === promise) this.pendingCallback = undefined
      })
    this.pendingCallback = { url: callbackUrl, promise }
    return promise
  }

  private async consumeAuthorizationCode(callbackUrl: string): Promise<KlockUserInfo> {
    const callback = new URL(callbackUrl)
    const stored = await this.config.storage.getAuxiliary(VERIFIER_KEY)
    if (!stored) throw new Error('No pending PKCE authorization')
    const pending: unknown = JSON.parse(stored)
    if (
      typeof pending !== 'object' ||
      pending === null ||
      typeof (pending as Record<string, unknown>).state !== 'string' ||
      typeof (pending as Record<string, unknown>).verifier !== 'string'
    )
      throw new Error('Invalid pending PKCE authorization')
    const { state, verifier } = pending as { state: string; verifier: string }
    // Validate OAuth state before deleting the stored PKCE verifier so mismatched
    // or spoofed callbacks cannot invalidate an in-flight authorization ceremony.
    if (callback.searchParams.get('state') !== state) throw new Error('OAuth state mismatch')
    await this.config.storage.removeAuxiliary(VERIFIER_KEY)
    const error = callback.searchParams.get('error')
    if (error) throw new Error(`OAuth authorization failed: ${error}`)
    const code = callback.searchParams.get('code')
    if (!code) throw new Error('OAuth callback did not include an authorization code')
    const tokens = await this.tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.config.redirectUri,
      client_id: this.config.clientId,
      code_verifier: verifier,
    })
    await this.persistOAuth(tokens)
    const user = await this.loadOAuthUserInfo(tokens.access_token)
    this.publish({ user, isLoading: false, error: null })
    return user
  }

  async restore(): Promise<KlockUserInfo | null> {
    const tokens = await this.config.storage.read()
    if (!tokens) {
      this.publish({ user: null, isLoading: false, error: null })
      return null
    }
    return this.validateOrRotate(tokens)
  }

  async revalidate(): Promise<KlockUserInfo | null> {
    const stored = await this.config.storage.read()
    if (!stored) return null
    return this.validateOrRotate(stored)
  }

  private async validateOrRotate(stored: StoredTokens): Promise<KlockUserInfo | null> {
    try {
      const user = await this.loadUserForStored(stored)
      this.publish({ user, isLoading: false, error: null })
      return user
    } catch (cause) {
      if (!isDefinitiveAuthError(cause)) {
        // Keep stored tokens and current session on transient network or 5xx errors.
        const error = cause instanceof Error ? cause : new Error(String(cause))
        this.publish({ user: this.state.user, isLoading: false, error })
        return this.state.user
      }
      const rotation = await this.rotateResult()
      if (rotation.status === 'auth_failed') {
        await this.config.storage.clear()
        this.completedCallback = undefined
        this.publish({ user: null, isLoading: false, error: null })
        return null
      }
      if (rotation.status === 'transient_error') {
        this.publish({ user: this.state.user, isLoading: false, error: rotation.error })
        return this.state.user
      }
      try {
        const user = await this.loadUserForStored(rotation.tokens)
        this.publish({ user, isLoading: false, error: null })
        return user
      } catch (loadErr) {
        if (isDefinitiveAuthError(loadErr)) {
          await this.config.storage.clear()
          this.completedCallback = undefined
          this.publish({ user: null, isLoading: false, error: null })
          return null
        }
        const error = loadErr instanceof Error ? loadErr : new Error(String(loadErr))
        this.publish({ user: this.state.user, isLoading: false, error })
        return this.state.user
      }
    }
  }

  async reload() {
    return this.revalidate()
  }

  async signOut() {
    const tokens = await this.config.storage.read()
    try {
      if (tokens?.tokenKind === 'session') {
        await this.fetcher(this.url('/auth/session/signout'), {
          method: 'POST',
          headers: this.headers(tokens.accessToken, tokens.csrfToken),
        })
      } else if (tokens?.refreshToken) {
        await this.fetcher(this.url('/oauth2/revoke'), {
          method: 'POST',
          headers: new Headers({
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-Klock-SDK': SDK_HEADER,
          }),
          body: new URLSearchParams({
            token: tokens.refreshToken,
            token_type_hint: 'refresh_token',
            client_id: this.config.clientId,
          }).toString(),
        })
      } else if (tokens?.accessToken) {
        await this.fetcher(this.url('/oauth2/revoke'), {
          method: 'POST',
          headers: new Headers({
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-Klock-SDK': SDK_HEADER,
          }),
          body: new URLSearchParams({
            token: tokens.accessToken,
            token_type_hint: 'access_token',
            client_id: this.config.clientId,
          }).toString(),
        })
      }
    } finally {
      this.completedCallback = undefined
      await this.config.storage.clear()
      this.publish({ user: null, isLoading: false, error: null })
    }
  }

  private async loadUserForStored(stored: StoredTokens): Promise<KlockUserInfo> {
    return stored.tokenKind === 'session'
      ? this.loadSessionUserInfo(stored.accessToken)
      : this.loadOAuthUserInfo(stored.accessToken)
  }

  private async loadOAuthUserInfo(accessToken: string): Promise<KlockUserInfo> {
    const response = await this.fetcher(this.url('/oauth2/userinfo'), {
      headers: this.headers(accessToken),
    })
    if (!response.ok) {
      const info = await this.errorInfo(response, `Userinfo request failed (${response.status})`)
      throw new AuthHttpError(info.message, response.status, info.code)
    }
    const body: unknown = await response.json()
    if (
      typeof body !== 'object' ||
      body === null ||
      !('sub' in body) ||
      typeof body.sub !== 'string'
    ) {
      throw new Error('Userinfo response did not contain a subject')
    }
    return body as KlockUserInfo
  }

  private async loadSessionUserInfo(accessToken: string): Promise<KlockUserInfo> {
    const headers = this.headers(accessToken)
    headers.set('Accept', 'application/json')
    const response = await this.fetcher(this.url('/auth/session/me'), { headers })
    if (!response.ok) {
      const info = await this.errorInfo(response, `Session request failed (${response.status})`)
      throw new AuthHttpError(info.message, response.status, info.code)
    }
    const csrfFromHeader = response.headers.get('X-CSRF-Token')
    if (csrfFromHeader) {
      const current = await this.config.storage.read()
      if (
        current &&
        current.tokenKind === 'session' &&
        current.accessToken === accessToken &&
        current.csrfToken !== csrfFromHeader
      ) {
        await this.config.storage.write({ ...current, csrfToken: csrfFromHeader })
      }
    }
    const body: unknown = await response.json()
    if (typeof body !== 'object' || body === null) {
      throw new Error('Session response did not contain a user profile')
    }
    const record = body as Record<string, unknown>
    const sub =
      typeof record.sub === 'string' ? record.sub : typeof record.id === 'string' ? record.id : null
    if (!sub) {
      throw new Error('Session response did not contain a subject')
    }
    return { ...record, sub } as KlockUserInfo
  }

  private async tokenRequest(values: Record<string, string>): Promise<OAuthTokens> {
    const response = await this.fetcher(this.url('/oauth2/token'), {
      method: 'POST',
      headers: new Headers({
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Klock-SDK': SDK_HEADER,
      }),
      body: new URLSearchParams(values).toString(),
    })
    if (!response.ok) {
      const info = await this.errorInfo(response, `Token request failed (${response.status})`)
      throw new AuthHttpError(info.message, response.status, info.code)
    }
    const body: unknown = await response.json()
    if (
      typeof body !== 'object' ||
      body === null ||
      typeof (body as Record<string, unknown>).access_token !== 'string'
    )
      throw new Error('Token response did not contain an access token')
    return body as OAuthTokens
  }

  private async persistOAuth(tokens: OAuthTokens, fallbackRefreshToken?: string) {
    const refreshToken = tokens.refresh_token ?? fallbackRefreshToken
    const next: StoredTokens = { accessToken: tokens.access_token }
    if (typeof refreshToken === 'string' && refreshToken !== '') {
      next.refreshToken = refreshToken
    }
    await this.config.storage.write(next)
    return next
  }

  private rotateResult(): Promise<RotationOutcome> {
    if (this.rotation) return this.rotation
    this.rotation = this.performRotation().finally(() => {
      this.rotation = undefined
    })
    return this.rotation
  }

  private async performRotation(): Promise<RotationOutcome> {
    const tokens = await this.config.storage.read()
    if (!tokens) {
      return { status: 'auth_failed', error: new AuthHttpError('No stored session', 401) }
    }
    if (tokens.tokenKind === 'session') {
      try {
        const body = tokens.refreshToken ? { refreshToken: tokens.refreshToken } : undefined
        const response = await this.jsonRequest(
          '/auth/session/refresh',
          'POST',
          body,
          tokens.accessToken,
          tokens.csrfToken,
        )
        if (!response.ok) {
          const info = await this.errorInfo(response, `Session refresh failed (${response.status})`)
          throw new AuthHttpError(info.message, response.status, info.code)
        }
        const payload = (await response.json()) as Record<string, unknown>
        const next = this.extractSessionTokens(
          payload,
          'Session refresh response did not include an access token',
        )
        if (!next.csrfToken && tokens.csrfToken) {
          next.csrfToken = tokens.csrfToken
        }
        await this.config.storage.write(next)
        return { status: 'rotated', tokens: next }
      } catch (cause) {
        if (isDefinitiveAuthError(cause)) {
          return { status: 'auth_failed', error: cause as Error }
        }
        return {
          status: 'transient_error',
          error: cause instanceof Error ? cause : new Error(String(cause)),
        }
      }
    }
    if (!tokens.refreshToken) {
      return {
        status: 'auth_failed',
        error: new AuthHttpError('No refresh token available', 401, 'invalid_grant'),
      }
    }
    try {
      const rotated = await this.tokenRequest({
        grant_type: 'refresh_token',
        refresh_token: tokens.refreshToken,
        client_id: this.config.clientId,
      })
      const persisted = await this.persistOAuth(rotated, tokens.refreshToken)
      return { status: 'rotated', tokens: persisted }
    } catch (cause) {
      if (isDefinitiveAuthError(cause)) {
        return { status: 'auth_failed', error: cause as Error }
      }
      return {
        status: 'transient_error',
        error: cause instanceof Error ? cause : new Error(String(cause)),
      }
    }
  }
}
