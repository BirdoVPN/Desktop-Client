/**
 * MR-3029: the fair-use note that goes with "Unlimited", as a link to the
 * Terms (Android `FairUseNote.kt`, iOS `FairUseNote.swift`).
 */
import { ExternalLink } from 'lucide-react';
import { white } from '@/lib/birdo-theme';
import { FAIR_USE_TERMS_URL, fairUseSentence } from '@/lib/fair-use';
import { openWebsite } from '@/lib/links';

export function FairUseNote({ devices, center = false }: { devices: number; center?: boolean }) {
  return (
    <button
      type="button"
      onClick={() => openWebsite(FAIR_USE_TERMS_URL)}
      className={`inline-flex items-center gap-1 text-[11px] underline underline-offset-2 ${center ? 'self-center' : 'self-start'}`}
      style={{ color: white.w60 }}
    >
      {fairUseSentence(devices)}
      <ExternalLink size={11} aria-hidden />
    </button>
  );
}
