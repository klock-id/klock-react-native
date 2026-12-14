# @klock-id/react-native

React Native and Expo authentication helpers for Klock. This package uses OAuth 2.1 authorization code flow with PKCE S256 and Klock's `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo`, and `/oauth2/revoke` endpoints.

## Install

```sh
pnpm add @klock-id/react-native @klock-id/js
```

Install and configure `expo-secure-store` for secure persisted refresh tokens. The SDK has no AsyncStorage default: pass a `SecureTokenStorage` wrapping a storage adapter. `InMemoryStorageAdapter` is intended for tests and non-persistent sessions.

```tsx
import {
  ExpoSecureStoreAdapter,
  KlockProvider,
  SecureTokenStorage,
} from '@klock-id/react-native';

const config = {
  baseUrl: 'https://auth.example.com/t/acme',
  clientId: 'mobile-app',
  redirectUri: 'com.example.app://auth/callback',
  scopes: ['openid', 'profile', 'offline_access'],
  storage: new SecureTokenStorage(new ExpoSecureStoreAdapter()),
};

export function App() {
  return <KlockProvider config={config}>{/* app */}</KlockProvider>;
}
```

Register the redirect URI as a custom URL scheme / universal link in the native app and as an allowed OAuth client redirect URI in Klock. The public OAuth client must allow the `authorization_code` and `refresh_token` grants and the SDK requests `openid` and `offline_access` for userinfo and persistent sessions. `KlockProvider` consumes initial and incoming deep links; call `useAuth().signInWithRedirect()` to begin login. For applications opening the system browser themselves, supply an `openAuthSession(url, redirectUri)` callback or use `exchangeCodeForTokens(callbackUrl)` to process a callback explicitly.

`useAuth()` exposes `isAuthenticated`, `isLoading`, `error`, `user`, `signInWithRedirect`, `exchangeCodeForTokens`, `signOut`, and `reload`. `useUser()` and `useSession()` provide focused views, while `SignedIn` / `SignedOut` render based on auth state. Sessions are revalidated on foreground and refresh token rotation is single-flight. SDK requests include `X-Klock-SDK: @klock-id/react-native/0.1.0`.

`useOrganization()` explicitly reports organization data as unavailable. Core's OAuth access tokens target the OAuth client and `/oauth2/userinfo` returns profile claims only; `/auth/session/switch-org` requires a Core session token, which this OAuth flow does not issue. The SDK does not call that session-only route with an OAuth token.

Optional peer integrations are `expo-secure-store`, `expo-web-browser`, `expo-auth-session`, `expo-crypto`, and `react-native-passkey`; no optional native module is required when corresponding adapter/browser behavior is not used.
