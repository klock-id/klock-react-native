type SecureStoreAPI = {
  getItemAsync(key: string): Promise<string | null>
  setItemAsync(key: string, value: string): Promise<void>
  deleteItemAsync(key: string): Promise<void>
}

export interface StorageAdapter {
  getItem(key: string): Promise<string | null>
  setItem(key: string, value: string): Promise<void>
  removeItem(key: string): Promise<void>
}

export class InMemoryStorageAdapter implements StorageAdapter {
  private readonly values = new Map<string, string>()
  async getItem(key: string) {
    return this.values.get(key) ?? null
  }
  async setItem(key: string, value: string) {
    this.values.set(key, value)
  }
  async removeItem(key: string) {
    this.values.delete(key)
  }
}

export class ExpoSecureStoreAdapter implements StorageAdapter {
  constructor(private readonly store?: SecureStoreAPI) {}
  // SecureStore is optional and may be absent in bare React Native apps.
  private async module() {
    return this.store ?? (await import('expo-secure-store'))
  }
  async getItem(key: string) {
    return (await this.module()).getItemAsync(key)
  }
  async setItem(key: string, value: string) {
    await (await this.module()).setItemAsync(key, value)
  }
  async removeItem(key: string) {
    await (await this.module()).deleteItemAsync(key)
  }
}

export type StoredTokens = {
  accessToken: string
  refreshToken?: string
  csrfToken?: string
  tokenKind?: 'oauth' | 'session'
}

export class SecureTokenStorage {
  constructor(
    private readonly adapter: StorageAdapter,
    private readonly key = 'klock.session',
  ) {}
  async read(): Promise<StoredTokens | null> {
    const raw = await this.adapter.getItem(this.key)
    if (!raw) return null
    try {
      const value: unknown = JSON.parse(raw)
      if (typeof value !== 'object' || value === null) return null
      const { refreshToken, accessToken, csrfToken, tokenKind } = value as Record<string, unknown>
      if (typeof accessToken !== 'string' || accessToken === '') return null
      const result: StoredTokens = { accessToken }
      if (typeof refreshToken === 'string' && refreshToken !== '') {
        result.refreshToken = refreshToken
      }
      if (typeof csrfToken === 'string' && csrfToken !== '') {
        result.csrfToken = csrfToken
      }
      if (tokenKind === 'oauth' || tokenKind === 'session') {
        result.tokenKind = tokenKind
      }
      return result
    } catch {
      return null
    }
  }
  async write(tokens: StoredTokens) {
    const payload: StoredTokens = { accessToken: tokens.accessToken }
    if (typeof tokens.refreshToken === 'string' && tokens.refreshToken !== '') {
      payload.refreshToken = tokens.refreshToken
    }
    if (typeof tokens.csrfToken === 'string' && tokens.csrfToken !== '') {
      payload.csrfToken = tokens.csrfToken
    }
    if (tokens.tokenKind === 'oauth' || tokens.tokenKind === 'session') {
      payload.tokenKind = tokens.tokenKind
    }
    await this.adapter.setItem(this.key, JSON.stringify(payload))
  }
  async clear() {
    await this.adapter.removeItem(this.key)
  }
  async getAuxiliary(key: string) {
    return this.adapter.getItem(key)
  }
  async setAuxiliary(key: string, value: string) {
    await this.adapter.setItem(key, value)
  }
  async removeAuxiliary(key: string) {
    await this.adapter.removeItem(key)
  }
}
