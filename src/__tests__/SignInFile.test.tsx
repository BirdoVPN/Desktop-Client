/**
 * MR-3369: the sign-in in a file, on a Linux system whose keyring does not
 * answer the app. Said once at a sign-in, and in Settings while it is so;
 * never asked and never said on Windows or macOS.
 *
 * Run: npx vitest run src/__tests__/SignInFile.test.tsx
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { Login } from '@/components/Login';
import { Settings } from '@/components/Settings';
import { SIGN_IN_IN_FILE_COPY, SIGN_IN_IN_FILE_NOTICE_COPY } from '@/lib/errors';
import { loadSignInFile } from '@/session/sign-in-file';
import { resetUpdater } from '@/session/updater';
import { defaultSettings, useAppStore } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/plugin-process', () => ({ relaunch: vi.fn() }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

const mockedInvoke = vi.mocked(invoke);

const LINUX_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko)';
const WINDOWS_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/120';
const MAC_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15';

function setUa(ua: string) {
  vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(ua);
}

/** What Rust answers to `is_sign_in_in_file`; an Error is thrown. */
let inFile: boolean | Error;

const asked = () => mockedInvoke.mock.calls.filter(([cmd]) => cmd === 'is_sign_in_in_file').length;

beforeEach(() => {
  resetUpdater();
  useAppStore.getState().logout();
  useAppStore.setState({ notice: null, signInInFile: false, settings: { ...defaultSettings } });
  inFile = true;
  mockedInvoke.mockReset();
  mockedInvoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'is_sign_in_in_file') {
      if (inFile instanceof Error) throw inFile;
      return inFile;
    }
    if (cmd === 'login') return { success: true, user: { email: 'a@example.com' }, requires_two_factor: false };
    if (cmd === 'check_biometric_available') return { available: false, enabled: false, method: 'none' };
    if (cmd === 'get_app_version') return '1.4.59';
    return undefined;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

async function signIn() {
  render(<Login />);
  await userEvent.type(screen.getByRole('textbox', { name: 'Email' }), 'a@example.com');
  await userEvent.type(screen.getByLabelText('Password'), 'pw');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  await waitFor(() => expect(useAppStore.getState().isAuthenticated).toBe(true));
}

describe('a sign-in that is kept in a file (Linux without a keyring)', () => {
  it('is said at the sign-in', async () => {
    setUa(LINUX_UA);
    await signIn();
    await waitFor(() => expect(useAppStore.getState().notice?.text).toBe(SIGN_IN_IN_FILE_NOTICE_COPY));
    expect(asked()).toBe(1);
  });

  it('is not said when the keyring has it', async () => {
    setUa(LINUX_UA);
    inFile = false;
    await signIn();
    await waitFor(() => expect(asked()).toBe(1));
    expect(useAppStore.getState().notice).toBeNull();
  });

  it.each([
    ['Windows', WINDOWS_UA],
    ['macOS', MAC_UA],
  ])('is not even asked on %s', async (_name, ua) => {
    setUa(ua);
    await signIn();
    await act(async () => {});
    expect(asked()).toBe(0);
    expect(useAppStore.getState().notice).toBeNull();
  });

  it('stands in Settings while it is so, and no notice comes with it', async () => {
    setUa(LINUX_UA);
    const { unmount } = render(<Settings />);
    expect(await screen.findByText(SIGN_IN_IN_FILE_COPY)).toBeInTheDocument();
    expect(useAppStore.getState().notice).toBeNull();
    unmount();
    // The keyring took the sign-in meanwhile: the next look says nothing.
    inFile = false;
    render(<Settings />);
    await waitFor(() => expect(screen.queryByText(SIGN_IN_IN_FILE_COPY)).not.toBeInTheDocument());
  });

  it('says nothing when Rust cannot answer', async () => {
    setUa(LINUX_UA);
    useAppStore.setState({ signInInFile: true });
    inFile = new Error('no answer');
    await loadSignInFile({ announce: true });
    expect(useAppStore.getState().signInInFile).toBe(false);
    expect(useAppStore.getState().notice).toBeNull();
  });
});
