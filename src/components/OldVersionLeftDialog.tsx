/**
 * MR-3065: an in-app update could not remove an older (MSI-era) version of
 * BirdoVPN, and Windows lists BirdoVPN twice. Removing the older entry would
 * delete files of this version, so the user is told, once, at the first start
 * after that update. The installer itself says it in a message box when it runs
 * with its window; an in-app update has none to spare (nsis-hooks.nsh, MR-3065).
 *
 * A dialog, not a notice: the text is long, it must stay until it is read, and a
 * session that comes back after the update shows notices of its own. It waits
 * while the app is locked (Hide App Contents) or still finding out whether it
 * is: nothing shows before the unlock.
 */
import { useEffect, useState } from 'react';
import { TriangleAlert } from 'lucide-react';
import { invoke } from '@tauri-apps/api/core';
import { BirdoButton, BirdoDialog } from '@/components/birdo';
import { status, white } from '@/lib/birdo-theme';

/** The installer's own text (BIRDO_OLD_VERSION_LEFT_TEXT), but for its last sentence. */
export const OLD_VERSION_LEFT_COPY =
  'BirdoVPN is installed, but Windows could not remove an older version of it. Please do not ' +
  'remove the older "BirdoVPN" entry in Windows\' list of apps: that would also delete files ' +
  'of the new version. The next update will try again.';

/** Once per run at most (Rust hands it out once); a failed read says nothing. */
export async function takeOldVersionLeft(): Promise<boolean> {
  try {
    return (await invoke('take_old_version_left')) === true;
  } catch {
    return false;
  }
}

export function OldVersionLeftDialog({ held = false }: { held?: boolean }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    void takeOldVersionLeft().then((left) => {
      if (left) setOpen(true);
    });
  }, []);
  const close = () => setOpen(false);
  return (
    <BirdoDialog
      open={open && !held}
      onClose={close}
      title="An older BirdoVPN is still installed"
      icon={TriangleAlert}
      iconColor={status.yellowLight}
    >
      <p className="text-[13px]" style={{ color: white.w60 }}>
        {OLD_VERSION_LEFT_COPY}
      </p>
      <BirdoButton text="OK" fullWidth onClick={close} />
    </BirdoDialog>
  );
}
