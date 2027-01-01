/**
 * `invoke` with the v2 error contract applied (W2-006, W2-012).
 *
 * Rejects with an `IpcError`, whatever shape Rust rejected with, so no caller
 * ever handles a raw string. And a `session_expired` from ANY command ends the
 * session here, once — in the UI and in Rust (REVIEW-WIN-012): before this,
 * every authenticated fetch swallowed its error, so a revoked or expired
 * session left the user in a signed-in shell with an empty server list and
 * "Free plan".
 *
 * An answer for a session that has ended by now, good or bad, rejects with
 * `cancelled`: it belongs to the account that asked, not to the one that may
 * have signed in since.
 */
import { invoke } from '@tauri-apps/api/core';
import { askingSession } from '@/lib/asking-session';
import { toIpcError, type IpcError } from '@/lib/ipc';
import { expireSession } from '@/session/session';

const SESSION_OVER: IpcError = {
  code: 'cancelled',
  message: 'The session that asked has ended.',
  retryable: false,
  retry_after_secs: null,
};

export async function command<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const stillSignedIn = askingSession();
  let answer: T;
  try {
    answer = await (args === undefined ? invoke<T>(cmd) : invoke<T>(cmd, args));
  } catch (e) {
    if (!stillSignedIn()) throw SESSION_OVER;
    const err = toIpcError(e);
    if (err.code === 'session_expired') expireSession();
    throw err;
  }
  if (!stillSignedIn()) throw SESSION_OVER;
  return answer;
}
