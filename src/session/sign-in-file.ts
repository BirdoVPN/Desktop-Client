/**
 * MR-3369: on a Linux system whose keyring does not answer the app, which runs
 * as root there, Rust keeps the sign-in in a file that only root can read
 * (`storage/session_file.rs`). The user is told at the sign-in, and Settings
 * says so for as long as it is so.
 */
import { invoke } from '@tauri-apps/api/core';
import { SIGN_IN_IN_FILE_NOTICE_COPY } from '@/lib/errors';
import { useAppStore } from '@/store/app-store';
import { isLinuxPlatform } from '@/utils/helpers';

/** Ask Rust where the sign-in is. `announce`: a sign-in was just made. */
export async function loadSignInFile({ announce }: { announce: boolean }): Promise<void> {
  if (!isLinuxPlatform()) return;
  let inFile = false;
  try {
    inFile = (await invoke<boolean>('is_sign_in_in_file')) === true;
  } catch {
    /* not known: nothing is said */
  }
  useAppStore.setState({ signInInFile: inFile });
  if (inFile && announce) {
    useAppStore.getState().showNotice({ text: SIGN_IN_IN_FILE_NOTICE_COPY, tone: 'info' });
  }
}
