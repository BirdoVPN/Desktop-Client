/**
 * When a change to a switch that shapes the tunnel applies, and that it costs a
 * brief reconnect. One note for every screen that has such switches.
 */
import { Info } from 'lucide-react';
import { SettingsNote } from '@/components/settings/SettingsRows';
import { useAppStore } from '@/store/app-store';
import { useReapplyWaits } from '@/session/settings-persist';

export function ApplyNote() {
  const connectionState = useAppStore((s) => s.connectionState);
  const reapplying = useAppStore((s) => s.reapplying);
  const waits = useReapplyWaits();
  return (
    <SettingsNote icon={Info} live>
      {reapplying
        ? 'Applying settings — reconnecting…'
        : waits || connectionState === 'reconnecting'
          ? 'Changes apply once you have been connected again for 30 seconds (brief reconnect).'
          : connectionState === 'connected'
            ? 'Changes apply to your current connection automatically (brief reconnect).'
            : 'Changes take effect on the next connection.'}
    </SettingsNote>
  );
}
