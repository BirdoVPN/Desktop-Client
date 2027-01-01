/**
 * Whose request is it? An answer can arrive after the session that asked for
 * it has ended. It says nothing about the account that is signed in then.
 */

/** How many sessions have ended since the app started. */
let ended = 0;

/** The store's `logout`: whoever is still waiting for an answer was the last session. */
export function sessionEnded(): void {
  ended += 1;
}

/**
 * Take it before a request goes out, and ask it once the answer is here:
 * whether the session that asked is still the one on screen.
 */
export function askingSession(): () => boolean {
  const asked = ended;
  return () => asked === ended;
}
