/**
 * The Mac app without administrator rights (MR-3179): the sign-in screen and
 * Home name the command that starts it with them.
 *
 * Against the real store.
 *
 * Run: npx vitest run src/__tests__/MacAdminNotice.test.tsx
 */
import { readFileSync } from 'node:fs';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { invoke } from '@tauri-apps/api/core';
import { HomeBanners } from '@/components/home/HomeBanners';
import { Login } from '@/components/Login';
import { MAC_ADMIN_COMMAND } from '@/components/MacAdminNotice';
import { useAppStore } from '@/store/app-store';

vi.mock('@tauri-apps/api/core');
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn(async () => () => {}) }));

const mockedInvoke = vi.mocked(invoke);
const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)';
const WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/141.0';
const LINUX = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko)';
const CANNOT_CONNECT = /BirdoVPN is not running as an administrator, so it cannot connect\./;

const on = (ua: string) => vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(ua);
/** Rust's answer to `get_admin_status`; every other command answers nothing. */
const rust = (admin: boolean, others: Record<string, unknown> = {}) =>
  mockedInvoke.mockImplementation(async (cmd: string) => (cmd === 'get_admin_status' ? admin : others[cmd]));

beforeEach(() => {
  vi.restoreAllMocks();
  mockedInvoke.mockReset();
  mockedInvoke.mockResolvedValue(undefined);
  useAppStore.getState().logout();
  useAppStore.setState({
    isAdmin: null,
    sessionEndedReason: null,
    dnsDegraded: [],
    giveUp: null,
    vpnError: null,
    commandError: null,
    killSwitchBlocking: false,
  });
});

describe('Home on a Mac without administrator rights', () => {
  it('names the way: the command, and what to do with it', () => {
    on(MAC);
    useAppStore.setState({ isAdmin: false });
    render(<HomeBanners onAction={() => {}} />);
    expect(screen.getAllByText(CANNOT_CONNECT)).toHaveLength(1);
    expect(screen.getByText(/Quit BirdoVPN, open Terminal, paste this command and press Return/)).toBeInTheDocument();
    expect(screen.getByText(MAC_ADMIN_COMMAND)).toBeInTheDocument();
    expect(screen.getByText(/Keep the Terminal window open/)).toBeInTheDocument();
    // MR-3329: starting it does not bring the internet back by itself; the user
    // chooses it.
    expect(
      screen.getByText(/If your internet stopped when BirdoVPN was closed, start it this way and choose Turn the internet back on\./),
    ).toBeInTheDocument();
  });

  it('copies the whole command, and says so only when it was copied', async () => {
    on(MAC);
    useAppStore.setState({ isAdmin: false });
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValueOnce(new Error('refused'));
    render(<HomeBanners onAction={() => {}} />);

    const copy = screen.getByRole('button', { name: 'Copy the command' });
    await user.click(copy);
    expect(await screen.findByText('Copying failed. Select the command and copy it.')).toBeInTheDocument();
    expect(screen.queryByText('Copied')).not.toBeInTheDocument();

    writeText.mockResolvedValueOnce(undefined);
    await user.click(copy);
    expect(await screen.findByText('Copied')).toBeInTheDocument();
    expect(screen.queryByText(/Copying failed/)).not.toBeInTheDocument();
    expect(writeText).toHaveBeenLastCalledWith(
      'sudo /Applications/BirdoVPN.app/Contents/MacOS/birdo-vpn-desktop',
    );
  });

  it.each([null, true])('says nothing while the answer is %s', (isAdmin) => {
    on(MAC);
    useAppStore.setState({ isAdmin });
    const { container } = render(<HomeBanners onAction={() => {}} />);
    expect(container).toBeEmptyDOMElement();
  });
});

it.each([
  ['Windows', WINDOWS],
  ['Linux', LINUX],
])('Home on %s keeps its one sentence, without a Mac command', (_name, ua) => {
  on(ua);
  useAppStore.setState({ isAdmin: false });
  render(<HomeBanners onAction={() => {}} />);
  expect(screen.getAllByText(CANNOT_CONNECT)).toHaveLength(1);
  expect(screen.queryByText(/Terminal|sudo/)).not.toBeInTheDocument();
});

describe('the sign-in screen', () => {
  it('says it on a Mac before anybody signs in', async () => {
    on(MAC);
    rust(false);
    render(<Login />);
    expect(await screen.findByText(MAC_ADMIN_COMMAND)).toBeInTheDocument();
    // The form is still there: an account can be used without connecting.
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
  });

  it('says nothing on a Mac that has the rights', async () => {
    on(MAC);
    rust(true);
    render(<Login />);
    await waitFor(() => expect(useAppStore.getState().isAdmin).toBe(true));
    expect(screen.queryByText(CANNOT_CONNECT)).not.toBeInTheDocument();
  });

  it('does not ask for a restart in the middle of a two-factor sign-in', async () => {
    on(MAC);
    rust(false, { login: { success: false, requires_two_factor: true, challenge_token: 'c' } });
    render(<Login />);
    await screen.findByText(MAC_ADMIN_COMMAND);
    await userEvent.type(screen.getByRole('textbox', { name: 'Email' }), 'me@example.com');
    await userEvent.type(screen.getByLabelText('Password'), 'x');
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Enter your authenticator code')).toBeInTheDocument();
    expect(screen.queryByText(MAC_ADMIN_COMMAND)).not.toBeInTheDocument();
  });

  it.each([
    ['Windows', WINDOWS],
    ['Linux', LINUX],
  ])('is as before on %s: it neither asks nor says it', async (_name, ua) => {
    on(ua);
    rust(false);
    render(<Login />);
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(mockedInvoke).not.toHaveBeenCalledWith('get_admin_status');
    expect(screen.queryByText(CANNOT_CONNECT)).not.toBeInTheDocument();
  });
});

it('the read-me and the uninstall page start the Mac app the same way', () => {
  for (const page of ['README.md', 'docs/UNINSTALL.md']) {
    expect(readFileSync(page, 'utf8'), page).toContain(MAC_ADMIN_COMMAND);
  }
});
