/**
 * One note at the top of Settings, only while the sign-in is kept in a file
 * because the keyring does not answer the app (Linux, MR-3369). Asked again
 * each time Settings opens: the first start on which the keyring answers moves
 * the sign-in there.
 */
import { useEffect } from 'react';
import { Info } from 'lucide-react';
import { SIGN_IN_IN_FILE_COPY } from '@/lib/errors';
import { loadSignInFile } from '@/session/sign-in-file';
import { useAppStore } from '@/store/app-store';
import { SettingsNote } from './SettingsRows';

export function SignInFileNote() {
  const inFile = useAppStore((s) => s.signInInFile);
  useEffect(() => {
    void loadSignInFile({ announce: false });
  }, []);
  return inFile ? <SettingsNote icon={Info}>{SIGN_IN_IN_FILE_COPY}</SettingsNote> : null;
}
