import { describe, it, expect, beforeEach, vi } from 'vitest'
import { migratePersistedState, useAppStore } from './app-store'
import { selectDisplayState, selectTunnelActive } from './selectors'
import { parseVpnStatus, type VpnStatus } from '@/lib/ipc'
import { CONSENT_VERSION, hasCurrentConsent } from '@/lib/consent'

/** A v2 status payload (snake_case), parsed exactly as the controller parses one. */
function status(fields: Record<string, unknown>): VpnStatus {
  const st = parseVpnStatus({ state: 'disconnected', kill_switch_blocking: false, error: null, ...fields })
  if (!st) throw new Error('fixture did not parse')
  return st
}

describe('useAppStore', () => {
  beforeEach(() => {
    // Reset store to initial state before each test
    useAppStore.setState({
      isAuthenticated: false,
      isLoading: false,
      userEmail: null,
      connectionState: 'disconnected',
      pendingAction: null,
      killSwitchBlocking: false,
      vpnError: null,
      commandError: null,
      giveUp: null,
      statusSeq: -1,
      dnsDegraded: [],
      currentServer: null,
      servers: [],
      favoriteServers: [],
      settings: {
        killSwitchEnabled: true,
        autoConnect: false,
        autostart: false,
        startMinimized: false,
        notifications: true,
        showIpInNotification: false,
        showLocationInNotification: false,
        preferredServerId: null,
        splitTunnelingEnabled: false,
        splitTunnelApps: [],
        customDns: null,
        customDnsEnabled: false,
        protocol: 'wireguard',
        localNetworkSharing: false,
        wireGuardPort: 'auto',
        wireGuardMtu: 0,
        multiHopEnabled: false,
        multiHopEntryNodeId: null,
        multiHopExitNodeId: null,
        stealthMode: false,
        quantumProtection: false,
        dnsFiltering: false,
        lockdownMode: true,
        fileLoggingEnabled: true,
      },
      acceptedConsentVersion: 0,
      isOnline: true,
    })
  })

  // ==========================================
  // Auth State
  // ==========================================

  describe('authentication', () => {
    it('should start unauthenticated', () => {
      const state = useAppStore.getState()
      expect(state.isAuthenticated).toBe(false)
      expect(state.userEmail).toBeNull()
    })

    it('should set authenticated state', () => {
      useAppStore.getState().setAuthenticated(true)
      expect(useAppStore.getState().isAuthenticated).toBe(true)
    })

    it('should set user email', () => {
      useAppStore.getState().setUserEmail('test@birdo.app')
      expect(useAppStore.getState().userEmail).toBe('test@birdo.app')
    })

    it('should clear state on logout', () => {
      // Set up authenticated state
      useAppStore.setState({
        isAuthenticated: true,
        userEmail: 'test@birdo.app',
        connectionState: 'connected',
        currentServer: makeMockServer('us-1'),
        lastServerId: 'us-1',
        servers: [makeMockServer('us-1')],
        liveStats: { bytesIn: 2048, bytesOut: 1024, uptimeSeconds: 60, latencyMs: 20 },
        killSwitchBlocking: true,
        pendingAction: 'disconnecting',
        settingsHydrated: true,
      })
      useAppStore.getState().updateSettings({
        preferredServerId: 'us-1',
        multiHopEnabled: true,
        multiHopEntryNodeId: 'ch-1',
        multiHopExitNodeId: 'is-1',
      })

      useAppStore.getState().logout()

      const state = useAppStore.getState()
      expect(state.isAuthenticated).toBe(false)
      expect(state.userEmail).toBeNull()
      expect(state.connectionState).toBe('disconnected')
      expect(state.currentServer).toBeNull()
      // The next account must not inherit this one's servers, choice or counters.
      expect(state.lastServerId).toBeNull()
      expect(state.servers).toEqual([])
      expect(state.liveStats).toBeNull()
      expect(state.killSwitchBlocking).toBe(false)
      expect(state.pendingAction).toBeNull()
      // REVIEW-WIN-007: nor its mirrored server, and the next session waits
      // for its own settings load before anything writes them.
      expect(state.settings.preferredServerId).toBeNull()
      // REVIEW-WIN2-023: nor its Multi-Hop route, which tray Quick Connect dials.
      expect(state.settings.multiHopEnabled).toBe(false)
      expect(state.settings.multiHopEntryNodeId).toBeNull()
      expect(state.settings.multiHopExitNodeId).toBeNull()
      expect(state.settingsHydrated).toBe(false)
    })
  })

  // ==========================================
  // Connection State Machine
  // ==========================================

  describe('connection state', () => {
    it('should start disconnected', () => {
      expect(useAppStore.getState().connectionState).toBe('disconnected')
    })

    it('should transition to connecting', () => {
      useAppStore.getState().setConnectionState('connecting')
      expect(useAppStore.getState().connectionState).toBe('connecting')
    })

    it('should transition connecting → connected', () => {
      useAppStore.getState().setConnectionState('connecting')
      useAppStore.getState().setConnectionState('connected')
      expect(useAppStore.getState().connectionState).toBe('connected')
    })

    it('should transition connected → disconnecting', () => {
      useAppStore.getState().setConnectionState('connected')
      useAppStore.getState().setConnectionState('disconnecting')
      expect(useAppStore.getState().connectionState).toBe('disconnecting')
    })

    it('should transition disconnecting → disconnected', () => {
      useAppStore.getState().setConnectionState('disconnecting')
      useAppStore.getState().setConnectionState('disconnected')
      expect(useAppStore.getState().connectionState).toBe('disconnected')
    })

    it('should handle error state', () => {
      useAppStore.getState().setConnectionState('connecting')
      useAppStore.getState().setConnectionState('error')
      expect(useAppStore.getState().connectionState).toBe('error')
    })
  })

  // ==========================================
  // Server Selection
  // ==========================================

  describe('server management', () => {
    it('should set servers list', () => {
      const servers = [makeMockServer('us-1'), makeMockServer('eu-1')]
      useAppStore.getState().setServers(servers)
      expect(useAppStore.getState().servers).toHaveLength(2)
    })

    it('should set current server', () => {
      const server = makeMockServer('us-1')
      useAppStore.getState().setCurrentServer(server)
      expect(useAppStore.getState().currentServer?.id).toBe('us-1')
    })

    it('should clear current server', () => {
      useAppStore.getState().setCurrentServer(makeMockServer('us-1'))
      useAppStore.getState().setCurrentServer(null)
      expect(useAppStore.getState().currentServer).toBeNull()
    })
  })

  // ==========================================
  // Favorites
  // ==========================================

  describe('favorites', () => {
    it('should add server to favorites', () => {
      useAppStore.getState().toggleFavorite('us-1')
      expect(useAppStore.getState().favoriteServers).toContain('us-1')
    })

    it('should remove server from favorites', () => {
      useAppStore.setState({ favoriteServers: ['us-1', 'eu-1'] })
      useAppStore.getState().toggleFavorite('us-1')
      expect(useAppStore.getState().favoriteServers).not.toContain('us-1')
      expect(useAppStore.getState().favoriteServers).toContain('eu-1')
    })

    it('should toggle favorite idempotently', () => {
      useAppStore.getState().toggleFavorite('us-1')
      useAppStore.getState().toggleFavorite('us-1')
      expect(useAppStore.getState().favoriteServers).not.toContain('us-1')
    })
  })

  // ==========================================
  // Settings
  // ==========================================

  describe('settings', () => {
    it('should have kill switch enabled by default', () => {
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(true)
    })

    it('should toggle kill switch', () => {
      useAppStore.getState().updateSettings({ killSwitchEnabled: false })
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false)
    })

    it('should have auto-connect disabled by default', () => {
      expect(useAppStore.getState().settings.autoConnect).toBe(false)
    })

    it('should toggle auto-connect', () => {
      useAppStore.getState().updateSettings({ autoConnect: true })
      expect(useAppStore.getState().settings.autoConnect).toBe(true)
    })

    it('should have notifications enabled by default', () => {
      expect(useAppStore.getState().settings.notifications).toBe(true)
    })

    it('should toggle notifications', () => {
      useAppStore.getState().updateSettings({ notifications: false })
      expect(useAppStore.getState().settings.notifications).toBe(false)
    })
  })

  // ==========================================
  // Consent
  // ==========================================

  describe('consent', () => {
    it('should start without consent', () => {
      expect(useAppStore.getState().acceptedConsentVersion).toBe(0)
      expect(hasCurrentConsent(useAppStore.getState().acceptedConsentVersion)).toBe(false)
    })

    it('accepting records the CURRENT text version (D7)', () => {
      useAppStore.getState().acceptConsent()
      expect(useAppStore.getState().acceptedConsentVersion).toBe(CONSENT_VERSION)
      expect(hasCurrentConsent(useAppStore.getState().acceptedConsentVersion)).toBe(true)
    })
  })

  // ==========================================
  // Network State
  // ==========================================

  describe('network state', () => {
    it('should start online', () => {
      expect(useAppStore.getState().isOnline).toBe(true)
    })

    it('should detect offline', () => {
      useAppStore.getState().setOnline(false)
      expect(useAppStore.getState().isOnline).toBe(false)
    })

    it('should detect back online', () => {
      useAppStore.getState().setOnline(false)
      useAppStore.getState().setOnline(true)
      expect(useAppStore.getState().isOnline).toBe(true)
    })
  })

  // ==========================================
  // VPN Settings (Android parity)
  // ==========================================

  describe('VPN settings', () => {
    it('should have local network sharing disabled by default', () => {
      expect(useAppStore.getState().settings.localNetworkSharing).toBe(false)
    })

    it('should update local network sharing', () => {
      useAppStore.getState().updateSettings({ localNetworkSharing: true })
      expect(useAppStore.getState().settings.localNetworkSharing).toBe(true)
    })

    it('should have auto wireguard port by default', () => {
      expect(useAppStore.getState().settings.wireGuardPort).toBe('auto')
    })

    it('should update wireguard port', () => {
      useAppStore.getState().updateSettings({ wireGuardPort: '51820' })
      expect(useAppStore.getState().settings.wireGuardPort).toBe('51820')
    })

    it('should have auto MTU by default', () => {
      expect(useAppStore.getState().settings.wireGuardMtu).toBe(0)
    })

    it('should update MTU', () => {
      useAppStore.getState().updateSettings({ wireGuardMtu: 1420 })
      expect(useAppStore.getState().settings.wireGuardMtu).toBe(1420)
    })

    // BirdoShield (D18) is opt-in. The `beforeEach` above seeds the settings
    // from a fixture, so asserting on THIS store instance would only test the
    // fixture (PR #160 review, nit 2): import a fresh module instance and read
    // the store's own `defaultSettings` before anything touches it.
    it('should have BirdoShield (dnsFiltering) OFF in the store default, not just the fixture', async () => {
      // `settings` is in the persist partialize: drop what earlier tests wrote
      // to localStorage so the fresh instance cannot rehydrate from it.
      localStorage.removeItem('birdo-vpn-storage')
      vi.resetModules()
      const fresh = await import('./app-store')
      expect(fresh.useAppStore.getState().settings.dnsFiltering).toBe(false)
      // And the Rust `AppSettings::default()` twin: quantum ON, stealth OFF.
      expect(fresh.useAppStore.getState().settings.quantumProtection).toBe(true)
      expect(fresh.useAppStore.getState().settings.stealthMode).toBe(false)
    })

    // The fleet gate is separate from the per-device preference: it is not
    // persisted and starts UNKNOWN (owner 2026-11-13: the BirdoShield row is
    // hidden until the config fetch says the gate is on).
    it('should default dnsFilteringAvailable to unknown and keep it out of persisted storage', async () => {
      localStorage.clear()
      vi.resetModules()
      const fresh = await import('./app-store')
      expect(fresh.useAppStore.getState().dnsFilteringAvailable).toBeUndefined()

      fresh.useAppStore.getState().setDnsFilteringAvailable(false)
      expect(fresh.useAppStore.getState().dnsFilteringAvailable).toBe(false)
      expect(localStorage.getItem('birdo-vpn-storage') ?? '').not.toContain(
        'dnsFilteringAvailable',
      )
    })

    it('should turn BirdoShield on via updateSettings', () => {
      useAppStore.getState().updateSettings({ dnsFiltering: true })
      expect(useAppStore.getState().settings.dnsFiltering).toBe(true)
    })
  })

  // ==========================================
  // Rust status (contract v2 §1): seq ordering and error ownership
  // ==========================================

  describe('applyVpnStatus', () => {
    it('applies a newer status and records its seq', () => {
      expect(useAppStore.getState().applyVpnStatus(status({ state: 'connected', seq: 3 }))).toBe(true)
      expect(useAppStore.getState().connectionState).toBe('connected')
      expect(useAppStore.getState().statusSeq).toBe(3)
    })

    it('drops a status older than the one applied — the stale-poll flip-back (W2-009)', () => {
      useAppStore.getState().applyVpnStatus(status({ state: 'disconnected', seq: 5 }))
      // A resync that read `connected` before the user's Disconnect, arriving late.
      expect(useAppStore.getState().applyVpnStatus(status({ state: 'connected', seq: 4 }))).toBe(false)
      expect(useAppStore.getState().connectionState).toBe('disconnected')
    })

    it('applies an EQUAL seq (a resync of the same state) without moving backwards', () => {
      useAppStore.getState().applyVpnStatus(status({ state: 'connected', seq: 7, dns_degraded: [] }))
      expect(
        useAppStore.getState().applyVpnStatus(status({ state: 'connected', seq: 7, dns_degraded: ['Wi-Fi'] })),
      ).toBe(true)
      expect(useAppStore.getState().dnsDegraded).toEqual(['Wi-Fi'])
    })

    it('an identical reading writes nothing, so subscribers do not re-render (W2-037)', () => {
      useAppStore.getState().applyVpnStatus(status({ state: 'connected', seq: 1, dns_degraded: [] }))
      const listener = vi.fn()
      const unsubscribe = useAppStore.subscribe(listener)
      useAppStore.getState().applyVpnStatus(status({ state: 'connected', seq: 1, dns_degraded: [] }))
      unsubscribe()
      expect(listener).not.toHaveBeenCalled()
    })

    it('a pre-v2 status without `seq` or `error` is applied and leaves a command error alone', () => {
      useAppStore.setState({ commandError: { code: 'device_limit', message: '', retryable: false, retry_after_secs: null } })
      const legacy = parseVpnStatus({ state: 'disconnected' })!
      expect(legacy.seq).toBeNull()
      expect(legacy.error).toBeUndefined()
      expect(useAppStore.getState().applyVpnStatus(legacy)).toBe(true)
      expect(useAppStore.getState().commandError?.code).toBe('device_limit')
    })

    it('records a reconnect give-up with its kind and attempts (P1-parity-020)', () => {
      useAppStore.getState().applyVpnStatus(status({ state: 'reconnecting', seq: 1, reconnect_attempt: 9, reconnect_max: 10 }))
      useAppStore.getState().applyVpnStatus(
        status({
          state: 'error',
          seq: 2,
          gave_up: { attempts: 10 },
          error: { code: 'server_unreachable', message: 'x', retryable: true, retry_after_secs: null },
        }),
      )
      expect(useAppStore.getState().giveUp).toEqual({ kind: 'never_established', attempts: 10 })
      useAppStore.getState().applyVpnStatus(status({ state: 'connecting', seq: 3 }))
      expect(useAppStore.getState().giveUp).toBeNull()
    })

    it('sees a give-up whose reconnecting status was coalesced away (REVIEW-WIN-009)', () => {
      // A breaker trip: TearDown (connected → reconnecting) and GiveUp
      // (→ error) back to back. The emitter sends the latest snapshot only, so
      // the UI can go straight from connected to error.
      useAppStore.getState().applyVpnStatus(status({ state: 'connected', seq: 1 }))
      useAppStore.getState().applyVpnStatus(
        status({
          state: 'error',
          seq: 3,
          gaveUp: { attempts: 0 },
          error: { code: 'server_unreachable', message: 'x', retryable: true, retry_after_secs: null },
        }),
      )
      expect(useAppStore.getState().giveUp).toEqual({ kind: 'never_established', attempts: 0 })
    })

    it('says that the block went with the session for as long as that error stands (MR-3622)', () => {
      const ended = {
        state: 'error',
        kill_switch_lifted: true,
        error: { code: 'evicted', message: 'x', retryable: false, retry_after_secs: null },
      }
      const block = () => {
        const s = useAppStore.getState()
        return [s.killSwitchEnding, s.killSwitchLifted]
      }
      const going = { ...ended, kill_switch_lifted: false, kill_switch_ending: true, kill_switch_blocking: true }
      useAppStore.getState().applyVpnStatus(status({ ...going, seq: 1 }))
      expect(block()).toEqual([true, false])
      useAppStore.getState().applyVpnStatus(status({ ...ended, seq: 2 }))
      expect(block()).toEqual([false, true])
      useAppStore.getState().applyVpnStatus(status({ state: 'connecting', seq: 3 }))
      expect(block()).toEqual([false, false])

      for (const last of [going, ended]) {
        useAppStore.getState().applyVpnStatus(status({ ...last, seq: useAppStore.getState().statusSeq + 1 }))
        expect(block()).toEqual([last === going, last === ended])
        useAppStore.getState().setConnectionState('disconnected')
        expect(block()).toEqual([false, false])
      }
    })

    it('an error that ends no recovery is not a give-up, whatever came before it', () => {
      useAppStore.getState().applyVpnStatus(status({ state: 'reconnecting', seq: 1 }))
      useAppStore.getState().applyVpnStatus(
        status({
          state: 'error',
          seq: 2,
          gaveUp: null,
          error: { code: 'revoked', message: 'x', retryable: false, retry_after_secs: null },
        }),
      )
      expect(useAppStore.getState().giveUp).toBeNull()
    })
  })

  describe('display state (the pending command over the Rust state)', () => {
    it('shows the pending command until Rust gets there', () => {
      expect(selectDisplayState({ connectionState: 'disconnected', pendingAction: 'connecting' })).toBe('connecting')
      expect(selectDisplayState({ connectionState: 'connected', pendingAction: 'connecting' })).toBe('connected')
      expect(selectDisplayState({ connectionState: 'connected', pendingAction: 'disconnecting' })).toBe('disconnecting')
      expect(selectDisplayState({ connectionState: 'disconnected', pendingAction: 'disconnecting' })).toBe('disconnected')
      expect(selectDisplayState({ connectionState: 'connected', pendingAction: 'switching' })).toBe('switching')
      expect(selectDisplayState({ connectionState: 'reconnecting', pendingAction: null })).toBe('reconnecting')
    })

    it('counts a held kill-switch block as an active tunnel, even when disconnected', () => {
      expect(selectTunnelActive({ connectionState: 'disconnected', pendingAction: null, killSwitchBlocking: false })).toBe(false)
      expect(selectTunnelActive({ connectionState: 'disconnected', pendingAction: null, killSwitchBlocking: true })).toBe(true)
      expect(selectTunnelActive({ connectionState: 'error', pendingAction: null, killSwitchBlocking: false })).toBe(true)
    })
  })

  describe('persisted settings migration', () => {
    it('merges an older saved settings object over the defaults and carries a Custom DNS list over as ON', async () => {
      localStorage.setItem(
        'birdo-vpn-storage',
        JSON.stringify({ state: { settings: { customDns: ['1.1.1.1'], killSwitchEnabled: false } }, version: 0 }),
      )
      await useAppStore.persist.rehydrate()
      const s = useAppStore.getState().settings
      expect(s.customDnsEnabled).toBe(true)
      expect(s.killSwitchEnabled).toBe(false)
      // A field the old object never had comes from the defaults, not undefined.
      expect(s.lockdownMode).toBe(true)
      localStorage.removeItem('birdo-vpn-storage')
    })

    // D7: the consent boolean became the version of the text accepted.
    it('an old consent TRUE becomes version 1, so an existing user sees the current text once', async () => {
      localStorage.setItem(
        'birdo-vpn-storage',
        JSON.stringify({ state: { hasAcceptedConsent: true, settings: { killSwitchEnabled: false } }, version: 0 }),
      )
      await useAppStore.persist.rehydrate()
      expect(useAppStore.getState().acceptedConsentVersion).toBe(1)
      expect(hasCurrentConsent(useAppStore.getState().acceptedConsentVersion)).toBe(false)
      expect(useAppStore.getState().settings.killSwitchEnabled).toBe(false)

      useAppStore.getState().acceptConsent()
      const blob = localStorage.getItem('birdo-vpn-storage') ?? '{}'
      const stored = JSON.parse(blob)
      // The blob is rewritten under the current version (2 since WIN-FIX-3).
      expect(stored.version).toBe(2)
      expect(stored.state.acceptedConsentVersion).toBe(CONSENT_VERSION)
      expect(stored.state).not.toHaveProperty('hasAcceptedConsent')

      // The next start reads the current version: not asked again. (The
      // reset below is persisted too, so the saved blob is put back first.)
      useAppStore.setState({ acceptedConsentVersion: 0 })
      localStorage.setItem('birdo-vpn-storage', blob)
      await useAppStore.persist.rehydrate()
      expect(hasCurrentConsent(useAppStore.getState().acceptedConsentVersion)).toBe(true)
      localStorage.removeItem('birdo-vpn-storage')
    })

    it('an old FALSE, or no answer at all, is never-accepted', () => {
      expect(migratePersistedState({ hasAcceptedConsent: false }, 0)).toEqual({ acceptedConsentVersion: 0 })
      expect(migratePersistedState({ lastServerId: 'x' }, 0)).toEqual({ lastServerId: 'x', acceptedConsentVersion: 0 })
      expect(migratePersistedState(undefined, 0)).toEqual({ acceptedConsentVersion: 0 })
      // A blob already on version 1 is left alone.
      expect(migratePersistedState({ acceptedConsentVersion: 2 }, 1)).toEqual({ acceptedConsentVersion: 2 })
    })

    // MR-2492: who chose the server on record is saved with it. A server an
    // older build saved, or an origin that is neither of the two, reads as
    // the user's: the reading that never takes it out of its country.
    it('keeps who chose the server on record, and reads anything unknown as the user', async () => {
      useAppStore.getState().setLastServerId('fra-1', 'automatic')
      const stored = JSON.parse(localStorage.getItem('birdo-vpn-storage') ?? '{}')
      expect(stored.state.lastServerId).toBe('fra-1')
      expect(stored.state.lastServerOrigin).toBe('automatic')

      const cases = [
        [{ lastServerId: 'fra-1' }, 'user'],
        [{ lastServerId: 'fra-1', lastServerOrigin: 'automatic' }, 'automatic'],
        [{ lastServerId: 'fra-1', lastServerOrigin: 'bogus' }, 'user'],
      ] as const
      for (const [saved, read] of cases) {
        useAppStore.setState({ lastServerOrigin: read === 'user' ? 'automatic' : 'user' })
        localStorage.setItem('birdo-vpn-storage', JSON.stringify({ state: saved, version: 2 }))
        await useAppStore.persist.rehydrate()
        expect(useAppStore.getState().lastServerOrigin, JSON.stringify(saved)).toBe(read)
      }
      localStorage.removeItem('birdo-vpn-storage')
    })

    it('a sign-out forgets who chose the server, with the server', () => {
      useAppStore.getState().setLastServerId('fra-1', 'automatic')
      useAppStore.getState().logout()
      expect(useAppStore.getState().lastServerId).toBeNull()
      expect(useAppStore.getState().lastServerOrigin).toBe('user')
    })

    it('a server recorded with no origin given is the user\'s', () => {
      useAppStore.getState().setLastServerId('fra-1', 'automatic')
      useAppStore.getState().setLastServerId('ams-1')
      expect(useAppStore.getState().lastServerOrigin).toBe('user')
    })

    // WIN-FIX-3: no relay answers WireGuard on 53 or a custom port, so a
    // saved one becomes "auto" once; the two real choices are kept.
    it('a dead WireGuard port is migrated to auto (1 → 2)', () => {
      for (const [stored, migrated] of [
        ['53', 'auto'],
        ['1194', 'auto'],
        ['', 'auto'],
        ['auto', 'auto'],
        ['51820', '51820'],
      ]) {
        const out = migratePersistedState({ settings: { wireGuardPort: stored, autoConnect: true } }, 1) as {
          settings: Record<string, unknown>
        }
        expect(out.settings).toEqual({ wireGuardPort: migrated, autoConnect: true })
      }
      // Already on version 2: untouched.
      expect(migratePersistedState({ settings: { wireGuardPort: '53' } }, 2)).toEqual({
        settings: { wireGuardPort: '53' },
      })
      // No settings in the blob: nothing is added.
      expect(migratePersistedState({ acceptedConsentVersion: 1 }, 1)).toEqual({ acceptedConsentVersion: 1 })
    })

    it('a stored port 53 rehydrates as auto', async () => {
      localStorage.setItem(
        'birdo-vpn-storage',
        JSON.stringify({ state: { settings: { wireGuardPort: '53' }, acceptedConsentVersion: 1 }, version: 1 }),
      )
      await useAppStore.persist.rehydrate()
      expect(useAppStore.getState().settings.wireGuardPort).toBe('auto')
      localStorage.removeItem('birdo-vpn-storage')
    })
  })
})

// ==========================================
// Helpers
// ==========================================

function makeMockServer(id: string, overrides: Partial<import('./app-store').Server> = {}): import('./app-store').Server {
  return {
    id,
    name: `Server ${id}`,
    country: 'United States',
    countryCode: 'US',
    city: 'Los Angeles',
    load: 25,
    isPremium: false,
    minPlan: 'RECON',
    isHighSpeed: false,
    isPortForwarding: false,
    isOnline: true,
    isAccessible: true,
    ...overrides,
  }
}
