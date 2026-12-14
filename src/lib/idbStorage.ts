import { Credential } from '../types';

export const IDB_DB_NAME = 'sieve_offline_cache';
const DB_VERSION = 1;
const STORE_NAME = 'app_cache';
const CREDENTIALS_KEY = 'credentials_dataset';

let cachedDbPromise: Promise<IDBDatabase | null> | null = null;

/**
 * Checks if IndexedDB is available in the current runtime environment.
 */
export function isIndexedDBAvailable(): boolean {
  try {
    return typeof window !== 'undefined' && 'indexedDB' in window && !!window.indexedDB;
  } catch {
    return false;
  }
}

/**
 * Resets the cached IndexedDB connection handle (used during cleanup/testing).
 */
export function resetIdbConnection(): void {
  if (!cachedDbPromise) return;
  const current = cachedDbPromise;
  cachedDbPromise = null;
  current
    .then((db) => {
      try {
        db?.close();
      } catch {
        // ignore
      }
    })
    .catch(() => {});
}

/**
 * Opens or returns the cached singleton Sieve IndexedDB database connection.
 */
function openDb(): Promise<IDBDatabase | null> {
  if (!isIndexedDBAvailable()) {
    return Promise.resolve(null);
  }

  if (cachedDbPromise) {
    return cachedDbPromise;
  }

  cachedDbPromise = new Promise((resolve) => {
    try {
      const request = window.indexedDB.open(IDB_DB_NAME, DB_VERSION);

      request.onupgradeneeded = (event: IDBVersionChangeEvent) => {
        const db = (event.target as IDBOpenDBRequest).result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
      };

      request.onsuccess = () => {
        const db = request.result;
        db.onversionchange = () => {
          try {
            db.close();
          } catch {
            // ignore
          }
          cachedDbPromise = null;
        };
        db.onclose = () => {
          cachedDbPromise = null;
        };
        resolve(db);
      };

      request.onerror = () => {
        console.warn('[idbStorage] Failed to open IndexedDB:', request.error);
        cachedDbPromise = null;
        resolve(null);
      };
    } catch (err) {
      console.warn('[idbStorage] Exception opening IndexedDB:', err);
      cachedDbPromise = null;
      resolve(null);
    }
  });

  return cachedDbPromise;
}

/**
 * Saves the entire credentials dataset into IndexedDB for persistent offline/reload storage.
 * Resolves only when the transaction actually commits (`tx.oncomplete`).
 */
export async function saveCredentialsToIdb(credentials: Credential[]): Promise<boolean> {
  const db = await openDb();
  if (!db) return false;

  return new Promise((resolve) => {
    let settled = false;
    const finish = (val: boolean) => {
      if (!settled) {
        settled = true;
        resolve(val);
      }
    };

    try {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      const req = store.put(credentials, CREDENTIALS_KEY);

      req.onerror = () => {
        console.warn('[idbStorage] Failed to store credentials:', req.error);
        finish(false);
      };
      tx.oncomplete = () => finish(true);
      tx.onerror = () => {
        console.warn('[idbStorage] Transaction failed saving credentials:', tx.error);
        finish(false);
      };
      tx.onabort = () => {
        console.warn('[idbStorage] Transaction aborted saving credentials:', tx.error);
        finish(false);
      };
    } catch (err) {
      console.warn('[idbStorage] Transaction error saving credentials:', err);
      cachedDbPromise = null;
      finish(false);
    }
  });
}

/**
 * Loads the credentials dataset from IndexedDB.
 */
export async function loadCredentialsFromIdb(): Promise<Credential[] | null> {
  const db = await openDb();
  if (!db) return null;

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.get(CREDENTIALS_KEY);

      req.onsuccess = () => {
        const result = req.result;
        if (Array.isArray(result)) {
          resolve(result);
        } else {
          resolve(null);
        }
      };
      req.onerror = () => {
        resolve(null);
      };
      tx.onerror = () => resolve(null);
      tx.onabort = () => resolve(null);
    } catch (err) {
      console.warn('[idbStorage] Transaction error loading credentials:', err);
      cachedDbPromise = null;
      resolve(null);
    }
  });
}

/**
 * Clears credentials from IndexedDB.
 */
export async function clearCredentialsInIdb(): Promise<void> {
  const db = await openDb();
  if (!db) return;

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      store.delete(CREDENTIALS_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
      tx.onabort = () => resolve();
    } catch {
      cachedDbPromise = null;
      resolve();
    }
  });
}

/**
 * Deletes the entire Sieve IndexedDB database (for shared-machine privacy wipes).
 */
export async function deleteIdbDatabase(): Promise<void> {
  await clearCredentialsInIdb();
  resetIdbConnection();

  if (!isIndexedDBAvailable()) return;

  return new Promise((resolve) => {
    try {
      const req = window.indexedDB.deleteDatabase(IDB_DB_NAME);
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      req.onblocked = () => resolve();
    } catch {
      resolve();
    }
  });
}
