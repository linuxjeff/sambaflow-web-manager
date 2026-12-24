/**
 * Copies text to the system clipboard reliably across both HTTPS (Clipboard API)
 * and plain HTTP / LAN / iframe contexts (textarea + execCommand fallback).
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return false;
  }

  // Prefer modern Clipboard API in secure contexts (HTTPS / localhost)
  if (
    window.isSecureContext &&
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function'
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback (e.g. iframe Permissions-Policy)
    }
  }

  // Fallback for HTTP LAN origins (e.g. http://sambaguard.local) or restricted iframes
  try {
    const activeEl = document.activeElement as HTMLElement | null;
    const dialogRoot = activeEl?.closest?.('[role="dialog"], dialog') as HTMLElement | null;
    const container = dialogRoot || document.body;

    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.setAttribute('aria-hidden', 'true');
    textarea.style.position = 'fixed';
    textarea.style.top = '0';
    textarea.style.left = '-9999px';
    textarea.style.width = '1px';
    textarea.style.height = '1px';
    textarea.style.padding = '0';
    textarea.style.border = '0';
    textarea.style.opacity = '0';
    textarea.style.fontSize = '16px';

    container.appendChild(textarea);

    const previousSelection = document.getSelection();
    const savedRanges: Range[] = [];
    if (previousSelection) {
      for (let i = 0; i < previousSelection.rangeCount; i += 1) {
        savedRanges.push(previousSelection.getRangeAt(i));
      }
    }

    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);

    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }

    container.removeChild(textarea);

    if (previousSelection) {
      previousSelection.removeAllRanges();
      for (const range of savedRanges) {
        try {
          previousSelection.addRange(range);
        } catch {
          // Ignore detached ranges
        }
      }
    }

    if (activeEl && typeof activeEl.focus === 'function' && document.contains(activeEl)) {
      try {
        activeEl.focus({ preventScroll: true });
      } catch {
        // Ignore focus restoration errors
      }
    }

    return copied;
  } catch {
    return false;
  }
}
