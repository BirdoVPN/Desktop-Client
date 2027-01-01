/**
 * MR-3065: after an in-app update that could not remove an older (MSI-era)
 * version, the app says so once: removing the older Apps & features entry
 * would delete files of this version. Rust hands the answer out once per run
 * (`take_old_version_left`); the dialog asks once, and shows nothing without it.
 *
 * Run: npx vitest run src/__tests__/OldVersionLeftDialog.test.tsx
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { invoke } from '@tauri-apps/api/core';
import { OLD_VERSION_LEFT_COPY, OldVersionLeftDialog } from '@/components/OldVersionLeftDialog';

vi.mock('@tauri-apps/api/core');

// Plain elements instead of animated ones, so mount/unmount is immediate.
function stripMotion(props: Record<string, unknown>) {
  const { initial: _i, animate: _a, exit: _e, transition: _t, whileHover: _h, whileTap: _p, ...rest } = props;
  return rest;
}
vi.mock('framer-motion', () => ({
  motion: {
    div: ({ children, ...props }: React.PropsWithChildren<Record<string, unknown>>) => (
      <div {...(stripMotion(props) as React.HTMLAttributes<HTMLDivElement>)}>{children}</div>
    ),
    button: ({ children, ...props }: React.PropsWithChildren<Record<string, unknown>>) => (
      <button {...(stripMotion(props) as React.ButtonHTMLAttributes<HTMLButtonElement>)}>{children}</button>
    ),
  },
  AnimatePresence: ({ children }: React.PropsWithChildren) => <>{children}</>,
  MotionConfig: ({ children }: React.PropsWithChildren) => <>{children}</>,
}));

function answer(left: unknown) {
  vi.mocked(invoke).mockImplementation(async (cmd: string) => {
    if (cmd === 'take_old_version_left') return left;
    throw new Error(`unexpected command ${cmd}`);
  });
}
const asked = () => vi.mocked(invoke).mock.calls.filter(([cmd]) => cmd === 'take_old_version_left').length;
// The answer is in, and whatever it set has rendered: only then does "nothing shown" mean something.
const settle = () =>
  act(async () => {
    await new Promise((r) => setTimeout(r, 20));
  });

function findUp(rel: string): string {
  let dir = process.cwd();
  for (let i = 0; i < 6; i++) {
    if (existsSync(resolve(dir, rel))) return resolve(dir, rel);
    dir = resolve(dir, '..');
  }
  throw new Error(`${rel} not found`);
}

describe('an older version the installer could not remove (MR-3065)', () => {
  beforeEach(() => {
    vi.mocked(invoke).mockReset();
  });

  it('is said once, until the user closes it', async () => {
    answer(true);
    render(<OldVersionLeftDialog />);
    expect(await screen.findByText(OLD_VERSION_LEFT_COPY)).toBeTruthy();
    expect(screen.getByText('An older BirdoVPN is still installed')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'OK' }));
    await waitFor(() => expect(screen.queryByText(OLD_VERSION_LEFT_COPY)).toBeNull());
    expect(asked()).toBe(1);
  });

  it('waits while the app is locked, and is said once it opens', async () => {
    answer(true);
    const { rerender } = render(<OldVersionLeftDialog held />);
    await waitFor(() => expect(asked()).toBe(1));
    await settle();
    expect(screen.queryByText(OLD_VERSION_LEFT_COPY)).toBeNull();
    rerender(<OldVersionLeftDialog held={false} />);
    expect(await screen.findByText(OLD_VERSION_LEFT_COPY)).toBeTruthy();
    expect(asked()).toBe(1);
  });

  it("says nothing without the installer's request, or when the read fails", async () => {
    for (const left of [false, null, 'true', 1]) {
      answer(left);
      const { unmount } = render(<OldVersionLeftDialog />);
      await waitFor(() => expect(asked()).toBe(1));
      await settle();
      expect(screen.queryByText(OLD_VERSION_LEFT_COPY)).toBeNull();
      unmount();
      vi.mocked(invoke).mockReset();
    }
    vi.mocked(invoke).mockRejectedValue(new Error('no such command'));
    render(<OldVersionLeftDialog />);
    await waitFor(() => expect(vi.mocked(invoke)).toHaveBeenCalledTimes(1));
    await settle();
    expect(screen.queryByText(OLD_VERSION_LEFT_COPY)).toBeNull();
  });

  it('is mounted on every screen, beside the notices, and held by the biometric cover', () => {
    const app = readFileSync(findUp('src/App.tsx'), 'utf8');
    const host = app.indexOf("<NoticeHost held={bioLock !== 'open'} />");
    const dialog = app.indexOf("<OldVersionLeftDialog held={bioLock !== 'open'} />");
    expect(host).toBeGreaterThan(0);
    expect(dialog).toBeGreaterThan(host);
    // Not behind a sign-in or a consent gate: it is about the install.
    expect(app.slice(host, dialog)).not.toMatch(/&&/);
  });

  it("keeps the installer's text, but for its last sentence", () => {
    const hooks = readFileSync(findUp('src-tauri/nsis-hooks.nsh'), 'utf8').replace(/\r/g, '');
    const m = hooks.match(/^!define BIRDO_OLD_VERSION_LEFT_TEXT `([^`]*)`$/m);
    expect(m).not.toBeNull();
    const installer = (m?.[1] ?? '').split('$\\n$\\n');
    expect(installer).toHaveLength(3);
    expect(installer[2]).toBe('Restart your PC, then run this installer again.');
    expect(OLD_VERSION_LEFT_COPY).toBe(`${installer[0]} ${installer[1]} The next update will try again.`);
  });
});
