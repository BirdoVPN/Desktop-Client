/**
 * After a deletion: the store subscriptions that go on billing (audit
 * 2026-09-29, A-8 / C-9). Only the user can cancel them.
 *
 * On Login and not in the dialog that deleted the account. There is no session
 * any more, so whatever the signed-in app does next (a request when the window
 * gets the focus back, another tab from the tray, the biometric cover) took
 * that dialog away before it was read. Here it stays until it is closed.
 */
import { useRef } from 'react';
import { ShieldAlert } from 'lucide-react';
import { BirdoButton, BirdoDialog } from '@/components/birdo';
import { status, white } from '@/lib/birdo-theme';
import { useAppStore } from '@/store/app-store';

export function StillBillingDialog() {
  const stores = useAppStore((s) => s.stillBilling);
  const done = () => useAppStore.setState({ stillBilling: null });
  const textRef = useRef<HTMLDivElement>(null);
  return (
    <BirdoDialog
      open={stores !== null}
      onClose={done}
      title="Account deleted"
      icon={ShieldAlert}
      iconColor={status.red}
      titleColor={status.red}
      // The text, not OK: it is said once, and a second Return after "Delete"
      // must not close it.
      initialFocusRef={textRef}
    >
      <div ref={textRef} tabIndex={-1} className="flex flex-col gap-4 outline-none">
        <p className="text-[13px]" style={{ color: white.w80 }}>
          Your account has been deleted. These subscriptions are still active and will keep billing
          until you cancel them in the store:
        </p>
        <ul className="list-disc pl-5 text-[13px]" style={{ color: white.w80 }}>
          {stores?.map((store) => (
            <li key={store}>{store}</li>
          ))}
        </ul>
        <p className="text-[12px]" style={{ color: white.w60 }}>
          Cancel them in your Apple or Google account settings. Birdo cannot cancel a store
          subscription for you.
        </p>
      </div>
      <BirdoButton text="OK" variant="primary" fullWidth onClick={done} />
    </BirdoDialog>
  );
}
