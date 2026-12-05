import { describe, it, expect } from 'vitest';
import {
  settingsFromRust,
  settingsToRust,
  formatBytes,
  formatDataCap,
  formatUptime,
  formatDate,
  anonymityPatch,
  formatAccountNumber,
  identityPatch,
  isPrivateDnsAddress,
  isValidMtu,
  maskAccountNumber,
  resolveAnonymousAccount,
  type RustSettings,
} from './helpers';

// A complete RustSettings payload; individual tests override single fields
// (and cast to RustSettings when deliberately omitting one to exercise the
// `?? default` fallbacks for older settings files).
const base: RustSettings = {
  killswitch_enabled: true,
  auto_connect: false,
  autostart: false,
  start_minimized: false,
  notifications_enabled: true,
  preferred_server_id: null,
  split_tunneling_enabled: false,
  split_tunnel_apps: [],
  custom_dns: null,
  local_network_sharing: false,
  wireguard_port: 'auto',
  wireguard_mtu: 0,
  multi_hop_enabled: false,
  multi_hop_entry_node_id: null,
  multi_hop_exit_node_id: null,
  stealth_mode: false,
  quantum_protection: true,
  lockdown_mode: true,
};

describe('settingsFromRust — v1.3.30/31 default guarantees', () => {
  it('defaults post-quantum ON when the field is absent (older settings file)', () => {
    const { quantum_protection: _omit, ...withoutPq } = base;
    const out = settingsFromRust(withoutPq as RustSettings);
    expect(out.quantumProtection).toBe(true);
  });

  it('preserves an explicit post-quantum=false (a real user choice)', () => {
    const out = settingsFromRust({ ...base, quantum_protection: false });
    expect(out.quantumProtection).toBe(false);
  });

  it('defaults kill switch ON when the field is absent', () => {
    const { killswitch_enabled: _omit, ...withoutKs } = base;
    const out = settingsFromRust(withoutKs as RustSettings);
    expect(out.killSwitchEnabled).toBe(true);
  });

  it('maps the remaining fields snake_case → camelCase', () => {
    const out = settingsFromRust({
      ...base,
      wireguard_port: '51820',
      wireguard_mtu: 1380,
      stealth_mode: true,
      multi_hop_enabled: true,
    });
    expect(out.wireGuardPort).toBe('51820');
    expect(out.wireGuardMtu).toBe(1380);
    expect(out.stealthMode).toBe(true);
    expect(out.multiHopEnabled).toBe(true);
  });

  // WIN-FIX-3: a port no relay answers, from a file an older build wrote, is
  // read as "auto" — never shown as a choice the screen no longer has.
  it('reads a dead WireGuard port as auto', () => {
    for (const port of ['53', '1194', 'custom', '']) {
      expect(settingsFromRust({ ...base, wireguard_port: port }).wireGuardPort).toBe('auto');
    }
    const { wireguard_port: _omit, ...withoutPort } = base;
    expect(settingsFromRust(withoutPort as RustSettings).wireGuardPort).toBe('auto');
  });
});

describe("the user's server country (MR-2513) preferred_server_country ↔ preferredServerCountry", () => {
  it('reads null when the key is absent: Rust omits it while unset, and no earlier file has it', () => {
    expect('preferred_server_country' in base).toBe(false);
    expect(settingsFromRust(base).preferredServerCountry).toBeNull();
  });

  it('maps it both ways, so a full save from the UI cannot drop it', () => {
    const chosen = settingsFromRust({ ...base, preferred_server_id: 'de-fra', preferred_server_country: 'DE' });
    expect(chosen.preferredServerCountry).toBe('DE');
    expect(settingsToRust(chosen).preferred_server_country).toBe('DE');
    expect(settingsToRust(settingsFromRust(base)).preferred_server_country).toBeNull();
  });
});

describe('BirdoShield (D18) dns_filtering ↔ dnsFiltering', () => {
  it('defaults OFF when the key is absent — the Rust struct omits it while false, and pre-D18 files never had it', () => {
    // `base` deliberately has no dns_filtering: that IS the wire shape for OFF.
    expect('dns_filtering' in base).toBe(false);
    expect(settingsFromRust(base).dnsFiltering).toBe(false);
  });

  it('maps an explicit dns_filtering: true to dnsFiltering: true', () => {
    expect(settingsFromRust({ ...base, dns_filtering: true }).dnsFiltering).toBe(true);
  });

  it('settingsToRust always writes dns_filtering, so a save cannot silently drop the choice', () => {
    const on = settingsFromRust({ ...base, dns_filtering: true });
    expect(settingsToRust(on).dns_filtering).toBe(true);
    const off = settingsFromRust(base);
    expect(settingsToRust(off).dns_filtering).toBe(false);
  });

  it('round-trips through both directions without touching neighbouring flags', () => {
    const rs = settingsToRust(settingsFromRust({ ...base, dns_filtering: true, stealth_mode: true }));
    expect(rs.dns_filtering).toBe(true);
    expect(rs.stealth_mode).toBe(true);
    expect(rs.quantum_protection).toBe(true);
    expect(rs.lockdown_mode).toBe(true);
  });
});

describe('crash reports (C-3) crash_reports_enabled ↔ crashReportsEnabled', () => {
  it('defaults OFF when the key is absent — Rust omits it while false, and no pre-opt-in file has it', () => {
    expect('crash_reports_enabled' in base).toBe(false);
    expect(settingsFromRust(base).crashReportsEnabled).toBe(false);
  });

  it('maps an explicit true, and settingsToRust always writes the key so a full save cannot drop the choice', () => {
    const on = settingsFromRust({ ...base, crash_reports_enabled: true });
    expect(on.crashReportsEnabled).toBe(true);
    expect(settingsToRust(on).crash_reports_enabled).toBe(true);
    expect(settingsToRust(settingsFromRust(base)).crash_reports_enabled).toBe(false);
  });
});

describe('on-device log (MR-808) file_logging_enabled ↔ fileLoggingEnabled', () => {
  it('defaults ON when the key is absent — Rust omits it while true, and no earlier file has it', () => {
    expect('file_logging_enabled' in base).toBe(false);
    expect(settingsFromRust(base).fileLoggingEnabled).toBe(true);
  });

  it('maps an explicit false, and settingsToRust always writes the key so a full save cannot switch it back on', () => {
    const off = settingsFromRust({ ...base, file_logging_enabled: false });
    expect(off.fileLoggingEnabled).toBe(false);
    expect(settingsToRust(off).file_logging_enabled).toBe(false);
    expect(settingsToRust(settingsFromRust(base)).file_logging_enabled).toBe(true);
  });
});

// friendlyVpnError (substring-matching free text) is gone: errors are mapped by
// their v2 code in lib/errors.ts (W2-012), tested in lib/errors.test.ts.

describe('Custom DNS on/off (P1-parity-042): Rust has no flag, so off = null on the wire', () => {
  it('a non-empty list from Rust reads as ON', () => {
    const s = settingsFromRust({ ...base, custom_dns: ['1.1.1.1'] });
    expect(s.customDnsEnabled).toBe(true);
    expect(s.customDns).toEqual(['1.1.1.1']);
  });

  it('switched OFF sends null but the addresses stay in the store', () => {
    const s = { ...settingsFromRust({ ...base, custom_dns: ['1.1.1.1', '8.8.8.8'] }), customDnsEnabled: false };
    expect(settingsToRust(s).custom_dns).toBeNull();
    expect(s.customDns).toEqual(['1.1.1.1', '8.8.8.8']);
  });

  it('switched ON with no addresses sends null, never an empty list', () => {
    const s = { ...settingsFromRust(base), customDnsEnabled: true, customDns: [] };
    expect(settingsToRust(s).custom_dns).toBeNull();
  });

  it('a private address is the user\'s own resolver (REVIEW-WIN2-006, the ranges Rust uses)', () => {
    for (const lan of ['192.168.1.2', '10.0.0.53', '172.16.0.1', '172.31.255.254']) {
      expect(isPrivateDnsAddress(lan)).toBe(true);
    }
    for (const other of ['9.9.9.9', '172.32.0.1', '172.15.0.1', '192.169.0.1', '11.0.0.1', '192.168.1.', 'x']) {
      expect(isPrivateDnsAddress(other)).toBe(false);
    }
  });
});

describe('formatting (iOS / Android FormatUtils parity, W2-031)', () => {
  it('uptime is MM:SS under an hour and H:MM:SS above', () => {
    expect(formatUptime(0)).toBe('00:00');
    expect(formatUptime(65)).toBe('01:05');
    expect(formatUptime(3599)).toBe('59:59');
    expect(formatUptime(3600)).toBe('1:00:00');
    expect(formatUptime(3 * 3600 + 7 * 60 + 9)).toBe('3:07:09');
  });

  it('bytes: KB and MB with one decimal, GB with two', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
    expect(formatBytes(1.5 * 1024 ** 3)).toBe('1.50 GB');
  });

  it('data cap: /auth/me sends BYTES, the chip says whole GB, and no cap is "Unlimited data"', () => {
    // The live free plan: 50 GB × 2^30. Printed raw it read "53687091200 GB / month".
    expect(formatDataCap(53_687_091_200)).toBe('50 GB / month');
    expect(formatDataCap(50 * 1024 ** 3)).toBe('50 GB / month');
    // 1 TiB stays in GB, as Android and the Limit tab print a 1024 GB cap.
    expect(formatDataCap(1024 ** 4)).toBe('1024 GB / month');
    expect(formatDataCap(1.5 * 1024 ** 3)).toBe('1.5 GB / month');
    // No cap: the backend's null is stored as 0.
    expect(formatDataCap(0)).toBe('Unlimited data');
    expect(formatDataCap(null)).toBe('Unlimited data');
    expect(formatDataCap(undefined)).toBe('Unlimited data');
    expect(formatDataCap(-1)).toBe('Unlimited data');
    expect(formatDataCap(Number.NaN)).toBe('Unlimited data');
    expect(formatDataCap(Number.POSITIVE_INFINITY)).toBe('Unlimited data');
  });

  it('dates read "MMM d, yyyy", and a bare calendar date is not shifted a day by the timezone', () => {
    expect(formatDate('2026-07-31')).toBe('Jul 31, 2026');
    expect(formatDate('')).toBeNull();
    expect(formatDate('not a date')).toBeNull();
    expect(formatDate('2026-01-05T12:00:00Z')).toMatch(/^Jan [45], 2026$/);
  });

  it('MTU accepts 1280–1500 only', () => {
    expect(isValidMtu('1280')).toBe(true);
    expect(isValidMtu('1500')).toBe(true);
    expect(isValidMtu('1279')).toBe(false);
    expect(isValidMtu('14')).toBe(false);
  });
});

describe('anonymous identity (P1-parity-007)', () => {
  it('formats the account number in six space-separated groups of four', () => {
    expect(formatAccountNumber('123456789012345678901234')).toBe('1234 5678 9012 3456 7890 1234');
    expect(formatAccountNumber('1234|5678')).toBe('1234 5678');
  });

  it('masks every group but the last by default (Account API item 86)', () => {
    expect(maskAccountNumber('123456789012345678901234')).toBe('•••• •••• •••• •••• •••• 1234');
  });
});

/**
 * Account API contract 2026-10-01, item 86: `/auth/me` sends `accountType`,
 * `isAnonymous` and `accountNumber` for every account (MR-918), and they are
 * the only thing read — never the synthetic email.
 */
describe('anonymous account resolution (item 86)', () => {
  it("the server's fields decide, and the number comes from accountNumber", () => {
    const patch = anonymityPatch({ is_anonymous: true, account_number: '999988887777666655554444' });
    expect(patch).toEqual({ isAnonymous: true, accountNumber: '999988887777666655554444' });
    expect(resolveAnonymousAccount({ isAnonymous: true, accountNumber: '999988887777666655554444' })).toEqual({
      isAnon: true,
      accountNumber: '999988887777666655554444',
    });
    expect(resolveAnonymousAccount({ isAnonymous: false, accountNumber: null })).toEqual({
      isAnon: false,
      accountNumber: null,
    });
  });

  it('a server that sends no number still reads as anonymous', () => {
    const patch = anonymityPatch({ is_anonymous: true, account_number: null });
    expect(patch).toEqual({ isAnonymous: true });
    expect(resolveAnonymousAccount({ isAnonymous: true, accountNumber: null })).toEqual({
      isAnon: true,
      accountNumber: null,
    });
  });

  it('MR-918: nothing is read from an email — the resolver does not even take one', () => {
    // Not known yet (no profile this session): not anonymous, no number.
    expect(resolveAnonymousAccount({ isAnonymous: null, accountNumber: null })).toEqual({
      isAnon: false,
      accountNumber: null,
    });
    // A standard account never carries a number, whatever arrives.
    expect(resolveAnonymousAccount({ isAnonymous: false, accountNumber: '999988887777666655554444' })).toEqual({
      isAnon: false,
      accountNumber: null,
    });
    expect(resolveAnonymousAccount.length).toBe(1);
  });

  it('only the documented 24 digits are taken as an account number', () => {
    expect(anonymityPatch({ is_anonymous: null, account_number: null })).toEqual({});
    expect(anonymityPatch({ account_number: '1234' })).toEqual({});
    expect(anonymityPatch({ account_number: '1234 5678 9012 3456 7890 1234' })).toEqual({});
  });
});

// WIN-FIX-3: the one identity patch App startup and Login both apply.
describe('identityPatch', () => {
  const signedIn = { is_authenticated: true, email: null, account_id: null, plan: null };

  it('carries hasPassword — false for an account without one', () => {
    expect(identityPatch({ ...signedIn, has_password: false }).hasPassword).toBe(false);
    expect(identityPatch({ ...signedIn, has_password: true }).hasPassword).toBe(true);
  });

  it('keeps the password prompt when the backend does not say', () => {
    expect(identityPatch(signedIn).hasPassword).toBe(true);
  });

  it('writes only what was received', () => {
    expect(identityPatch(signedIn)).toEqual({ status: 'active', hasPassword: true });
    expect(
      identityPatch({
        is_authenticated: true,
        email: 'a@b.co',
        account_id: 'acc-1',
        plan: 'operative',
        has_password: false,
        is_anonymous: false,
      }),
    ).toEqual({
      email: 'a@b.co',
      accountId: 'acc-1',
      plan: 'operative',
      status: 'active',
      hasPassword: false,
      isAnonymous: false,
    });
    // Not signed in: no claim about the account's state or password.
    expect(identityPatch({ ...signedIn, is_authenticated: false, has_password: false })).toEqual({});
  });
});
