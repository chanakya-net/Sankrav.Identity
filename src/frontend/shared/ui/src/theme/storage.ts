export function tryReadStorageItem(
  doc: Document,
  key: string,
): { readonly readable: boolean; readonly value: string | null } {
  try {
    const storage = doc.defaultView?.localStorage;
    if (!storage) {
      return { readable: false, value: null };
    }
    return { readable: true, value: storage.getItem(key) };
  } catch {
    return { readable: false, value: null };
  }
}

export function savePreference(doc: Document, key: string | null, value: string): void {
  if (!key) return;
  try {
    doc.defaultView?.localStorage?.setItem(key, value);
  } catch {
    /* Keep the in-memory preference when storage is unavailable. */
  }
}
