/**
 * One note at the top of Settings and VPN Settings, only while the saved
 * settings are root's and this start is not root (macOS and Linux). The app
 * connects only as an administrator there, and that start keeps its settings
 * where no other can read them. A start from Finder or the desktop menu then
 * showed the defaults as if they were the saved settings.
 */
import { Info } from 'lucide-react';
import { useAppStore } from '@/store/app-store';
import { SETTINGS_ADMIN_OWNED_COPY } from '@/lib/errors';
import { SettingsNote } from './SettingsRows';

export function AdminOwnedSettingsNote() {
  const adminOwned = useAppStore((s) => s.settingsAdminOwned);
  return adminOwned ? <SettingsNote icon={Info}>{SETTINGS_ADMIN_OWNED_COPY}</SettingsNote> : null;
}
