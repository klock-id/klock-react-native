'use client'

import {
  createContext,
  type ReactNode,
  useContext,
  useEffect,
  useMemo,
  useSyncExternalStore,
} from 'react'
import { Linking } from 'react-native'
import type {
  AuthConfig,
  AuthState,
  KlockUserInfo,
  LinkAccountInput,
  SmsChallenge,
  SmsVerifyResult,
  SsoDiscovery,
} from './auth.js'
import { KlockNativeAuth } from './auth.js'

export type {
  AuthConfig,
  AuthState,
  KlockUserInfo,
  LinkAccountInput,
  OAuthTokens,
  SmsChallenge,
  SmsVerifyResult,
  SsoDiscovery,
} from './auth.js'
export { KlockNativeAuth } from './auth.js'
export type { StorageAdapter } from './storage.js'
export { ExpoSecureStoreAdapter, InMemoryStorageAdapter, SecureTokenStorage } from './storage.js'

type AuthValue = AuthState & {
  isAuthenticated: boolean
  signInWithRedirect: () => Promise<string | null>
  exchangeCodeForTokens: (callbackUrl: string) => Promise<KlockUserInfo>
  signOut: () => Promise<void>
  reload: () => Promise<KlockUserInfo | null>
  discoverSso: (email: string) => Promise<SsoDiscovery>
  startSmsPasswordless: (phone: string) => Promise<SmsChallenge>
  verifySmsPasswordless: (challengeId: string, code: string) => Promise<SmsVerifyResult>
  linkAccount: (input: LinkAccountInput) => Promise<void>
  unlinkAccount: (provider: string) => Promise<void>
  client: KlockNativeAuth
}
const AuthContext = createContext<AuthValue | null>(null)

function matchesRedirectUrl(callbackUrl: string, redirectUri: string) {
  try {
    const callback = new URL(callbackUrl)
    const redirect = new URL(redirectUri)
    return (
      callback.protocol === redirect.protocol &&
      callback.host === redirect.host &&
      callback.pathname === redirect.pathname
    )
  } catch {
    return false
  }
}

export type KlockProviderProps = { config: AuthConfig; children: ReactNode }
export function KlockProvider({ config, children }: KlockProviderProps) {
  const client = useMemo(() => new KlockNativeAuth(config), [config])
  const state = useSyncExternalStore(client.subscribe, client.getSnapshot, client.getSnapshot)
  useEffect(() => {
    void client.restore().catch((cause) => {
      client.reportError(cause)
    })
    const handleUrl = (url: string) => {
      if (matchesRedirectUrl(url, config.redirectUri))
        void client.exchangeCodeForTokens(url).catch((cause) => client.reportError(cause))
    }
    const urlSubscription = Linking.addEventListener('url', ({ url }) => handleUrl(url))
    void Linking.getInitialURL()
      .then((url) => {
        if (url) handleUrl(url)
      })
      .catch((cause) => client.reportError(cause))
    return () => {
      urlSubscription.remove()
      client.dispose()
    }
  }, [client, config.redirectUri])
  const value = useMemo<AuthValue>(
    () => ({
      ...state,
      isAuthenticated: state.user !== null,
      signInWithRedirect: async () => {
        const callbackUrl = await client.signInWithRedirect()
        if (callbackUrl && matchesRedirectUrl(callbackUrl, config.redirectUri))
          await client.exchangeCodeForTokens(callbackUrl)
        return callbackUrl
      },
      exchangeCodeForTokens: (callbackUrl) => client.exchangeCodeForTokens(callbackUrl),
      signOut: () => client.signOut(),
      reload: () => client.reload(),
      discoverSso: (email) => client.discoverSso(email),
      startSmsPasswordless: (phone) => client.startSmsPasswordless(phone),
      verifySmsPasswordless: (challengeId, code) => client.verifySmsPasswordless(challengeId, code),
      linkAccount: (input) => client.linkAccount(input),
      unlinkAccount: (provider) => client.unlinkAccount(provider),
      client,
    }),
    [client, config.redirectUri, state],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const auth = useContext(AuthContext)
  if (!auth) throw new Error('Klock hooks require a KlockProvider')
  return auth
}
export function useUser() {
  return useAuth().user
}
export function useSession() {
  const { user, isLoading, error, reload, isAuthenticated } = useAuth()
  return { user, isLoading, error, reload, isAuthenticated }
}
export function useOrganization() {
  const { isAuthenticated } = useAuth()
  return {
    orgId: null,
    isAuthenticated,
    supported: false as const,
    limitation:
      'Core OAuth userinfo exposes profile claims only; organization switching requires a Core session token.',
  }
}
export function SignedIn({ children }: { children: ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth()
  return !isLoading && isAuthenticated ? children : null
}
export function SignedOut({ children }: { children: ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth()
  return !isLoading && !isAuthenticated ? children : null
}
