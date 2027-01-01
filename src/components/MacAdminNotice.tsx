/**
 * How to start BirdoVPN with administrator rights on a Mac (MR-3179).
 *
 * The tunnel, the routes and the firewall need root there, and macOS does not
 * ask for it when the app is opened by a double-click. The app used to say
 * only that it "is not running as an administrator", after sign-in, with no
 * way on. This names the way, on the sign-in screen as well: an account that
 * signs in first has to quit and start again.
 *
 * The command is the one the download page and docs/UNINSTALL.md use. Change
 * it in all of them or in none.
 */
import { useState } from 'react';
import { Check, Copy, ShieldAlert } from 'lucide-react';
import { status, white } from '@/lib/birdo-theme';
import { useAppStore } from '@/store/app-store';
import { isMacPlatform } from '@/utils/helpers';

export const MAC_ADMIN_COMMAND = 'sudo /Applications/BirdoVPN.app/Contents/MacOS/birdo-vpn-desktop';

/** Renders nothing until Rust said that this run has no administrator rights, and nothing off macOS. */
export function MacAdminNotice() {
  const isAdmin = useAppStore((s) => s.isAdmin);
  const [copied, setCopied] = useState<'no' | 'yes' | 'failed'>('no');
  if (isAdmin !== false || !isMacPlatform()) return null;

  // Straight from the click: WKWebView allows a clipboard write only there.
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(MAC_ADMIN_COMMAND);
      setCopied('yes');
    } catch {
      setCopied('failed');
    }
  };

  return (
    <section
      aria-label="Administrator rights needed"
      className="birdo-banner mb-2.5 rounded-2xl px-3.5 py-3 text-xs leading-snug"
      style={{
        backgroundColor: 'rgba(245,158,11,0.10)',
        border: '1px solid rgba(245,158,11,0.30)',
        color: status.yellowLight,
      }}
    >
      <p className="flex items-start gap-2.5">
        <ShieldAlert size={18} className="shrink-0" aria-hidden />
        <span>
          BirdoVPN is not running as an administrator, so it cannot connect. Quit BirdoVPN, open Terminal, paste this
          command and press Return. Terminal asks for your Mac&apos;s password.
        </span>
      </p>
      <div className="mt-2 flex items-center gap-2">
        <code className="min-w-0 flex-1 select-all break-all font-mono text-[11px]" style={{ color: white.w100 }}>
          {MAC_ADMIN_COMMAND}
        </code>
        <button
          type="button"
          onClick={copy}
          aria-label="Copy the command"
          className="flex shrink-0 items-center gap-1 rounded-birdo-xs px-2 py-1 font-semibold hover:bg-white/10"
          style={{ border: '1px solid rgba(245,158,11,0.30)' }}
        >
          {copied === 'yes' ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
          {copied === 'yes' ? 'Copied' : 'Copy'}
        </button>
      </div>
      <p role="status">
        {copied === 'failed' && <span className="mt-2 block">Copying failed. Select the command and copy it.</span>}
      </p>
      <p className="mt-2">
        Keep the Terminal window open while you use BirdoVPN. If your internet stopped when BirdoVPN was closed,
        start it this way and choose Turn the internet back on.
      </p>
    </section>
  );
}
