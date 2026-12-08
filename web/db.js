/* ============================================================================
 * WIFINEXUS — Local IndexedDB Persistent Storage Layer (Static GitHub Pages)
 * ----------------------------------------------------------------------------
 * Browser-profile local storage ONLY (NOT a centralized MySQL server).
 * Data persists across refreshes and browser restarts within this browser.
 * ============================================================================ */
(() => {
    "use strict";

    const DB_NAME = "wifinexus_local_db";
    const DB_VERSION = 1;
    const MAX_IMPORT_BYTES = 5 * 1024 * 1024; // 5 MB safety limit

    const STORES = {
        employees: { keyPath: "employeeId" },
        admins: { keyPath: "username" },
        devices: { keyPath: "deviceId" },
        hotspotInventory: { keyPath: "clientId" },
        alerts: { keyPath: "alertId", autoIncrement: true },
        riskAssessments: { keyPath: "assessmentId", autoIncrement: true },
        networkHistory: { keyPath: "eventId", autoIncrement: true },
        appLogs: { keyPath: "logId", autoIncrement: true },
        securitySettings: { keyPath: "key" },
        activityHistory: { keyPath: "activityId", autoIncrement: true },
        esp32Config: { keyPath: "key" },
        preferences: { keyPath: "key" }
    };

    const STORE_NAMES = Object.keys(STORES);

    let dbInstance = null;
    const meta = {
        available: typeof indexedDB !== "undefined",
        open: false,
        version: DB_VERSION,
        lastWriteAt: null,
        lastBackupAt: null,
        storageErrors: []
    };

    function recordError(operation, err) {
        const msg = `${new Date().toISOString()} [${operation}] ${err && err.message ? err.message : String(err)}`;
        meta.storageErrors.unshift(msg);
        if (meta.storageErrors.length > 50) meta.storageErrors.length = 50;
        return msg;
    }

    function open() {
        if (dbInstance) return Promise.resolve(dbInstance);
        if (!meta.available) {
            const err = new Error("IndexedDB is unavailable in this browser environment.");
            recordError("open", err);
            return Promise.reject(err);
        }

        return new Promise((resolve, reject) => {
            try {
                const req = indexedDB.open(DB_NAME, DB_VERSION);

                req.onupgradeneeded = (event) => {
                    const db = event.target.result;
                    // Versioned, non-destructive store creation / future migrations
                    for (const [name, opts] of Object.entries(STORES)) {
                        if (!db.objectStoreNames.contains(name)) {
                            db.createObjectStore(name, opts);
                        }
                    }
                };

                req.onsuccess = (event) => {
                    dbInstance = event.target.result;
                    meta.open = true;
                    dbInstance.onversionchange = () => {
                        dbInstance.close();
                        dbInstance = null;
                        meta.open = false;
                    };
                    resolve(dbInstance);
                };

                req.onerror = () => {
                    const err = req.error || new Error("Failed to open IndexedDB.");
                    recordError("open", err);
                    reject(err);
                };

                req.onblocked = () => {
                    const err = new Error("IndexedDB upgrade blocked by another open tab.");
                    recordError("open", err);
                    reject(err);
                };
            } catch (err) {
                recordError("open", err);
                reject(err);
            }
        });
    }

    async function runTx(storeName, mode, operationFn) {
        const db = await open();
        return new Promise((resolve, reject) => {
            try {
                const tx = db.transaction(storeName, mode);
                const store = tx.objectStore(storeName);
                let result;
                const req = operationFn(store);
                if (req) {
                    req.onsuccess = () => {
                        result = req.result;
                    };
                    req.onerror = () => {
                        const err = req.error || new Error(`IndexedDB request failed on ${storeName}`);
                        recordError(`${mode}:${storeName}`, err);
                        reject(err);
                    };
                }
                tx.oncomplete = () => {
                    if (mode === "readwrite") {
                        meta.lastWriteAt = new Date().toISOString();
                    }
                    resolve(result);
                };
                tx.onerror = () => {
                    const err = tx.error || new Error(`IndexedDB transaction failed on ${storeName}`);
                    recordError(`${mode}:${storeName}`, err);
                    reject(err);
                };
                tx.onabort = () => {
                    const err = tx.error || new Error(`IndexedDB transaction aborted on ${storeName}`);
                    recordError(`${mode}:${storeName}`, err);
                    reject(err);
                };
            } catch (err) {
                recordError(`${mode}:${storeName}`, err);
                reject(err);
            }
        });
    }

    function getAll(storeName) {
        return runTx(storeName, "readonly", (s) => s.getAll()).then((rows) => Array.isArray(rows) ? rows : []);
    }

    function get(storeName, key) {
        return runTx(storeName, "readonly", (s) => s.get(key));
    }

    function put(storeName, record) {
        return runTx(storeName, "readwrite", (s) => s.put(record));
    }

    function add(storeName, record) {
        return runTx(storeName, "readwrite", (s) => s.add(record));
    }

    function remove(storeName, key) {
        return runTx(storeName, "readwrite", (s) => s.delete(key));
    }

    function clearStore(storeName) {
        return runTx(storeName, "readwrite", (s) => s.clear());
    }

    function count(storeName) {
        return runTx(storeName, "readonly", (s) => s.count());
    }

    async function getStoreCounts() {
        const counts = {};
        for (const name of STORE_NAMES) {
            counts[name] = await count(name);
        }
        return counts;
    }

    async function getStorageEstimate() {
        if (navigator.storage && typeof navigator.storage.estimate === "function") {
            try {
                const est = await navigator.storage.estimate();
                return {
                    supported: true,
                    usageBytes: Number(est.usage || 0),
                    quotaBytes: Number(est.quota || 0)
                };
            } catch (_) {
                return { supported: false, usageBytes: 0, quotaBytes: 0 };
            }
        }
        return { supported: false, usageBytes: 0, quotaBytes: 0 };
    }

    async function exportAllJson() {
        const data = {};
        for (const name of STORE_NAMES) {
            data[name] = await getAll(name);
        }
        meta.lastBackupAt = new Date().toISOString();
        await put("preferences", { key: "lastBackupAt", value: meta.lastBackupAt }).catch(() => {});
        return {
            application: "WIFINEXUS",
            mode: "GITHUB_PAGES_LOCAL_INDEXEDDB",
            schemaVersion: DB_VERSION,
            exportedAt: meta.lastBackupAt,
            notice: "Local browser backup exported from IndexedDB. Not a centralized MySQL dump.",
            stores: data
        };
    }

    async function importAllJson(rawText, byteSize) {
        if (byteSize && byteSize > MAX_IMPORT_BYTES) {
            throw new Error(`Backup file exceeds maximum allowed size (${MAX_IMPORT_BYTES / (1024 * 1024)} MB).`);
        }
        let parsed;
        try {
            parsed = JSON.parse(rawText);
        } catch (_) {
            throw new Error("Invalid JSON file. Could not parse backup payload.");
        }
        if (!parsed || typeof parsed !== "object" || parsed.application !== "WIFINEXUS" || !parsed.stores || typeof parsed.stores !== "object") {
            throw new Error("Unrecognized backup schema. Expected a WIFINEXUS IndexedDB JSON export.");
        }

        let importedTotal = 0;
        for (const name of STORE_NAMES) {
            if (!Array.isArray(parsed.stores[name])) continue;
            await clearStore(name);
            for (const item of parsed.stores[name]) {
                if (item && typeof item === "object") {
                    await put(name, item);
                    importedTotal++;
                }
            }
        }
        return { importedTotal, exportedAt: parsed.exportedAt || "Unknown" };
    }

    async function resetAllData() {
        for (const name of STORE_NAMES) {
            await clearStore(name);
        }
        meta.lastBackupAt = null;
        return true;
    }

    function getStatus() {
        return {
            dbName: DB_NAME,
            version: DB_VERSION,
            available: meta.available,
            open: meta.open,
            storeNames: [...STORE_NAMES],
            lastWriteAt: meta.lastWriteAt,
            lastBackupAt: meta.lastBackupAt,
            storageErrors: [...meta.storageErrors]
        };
    }

    window.WifinexusDB = {
        DB_NAME,
        DB_VERSION,
        STORES,
        STORE_NAMES,
        MAX_IMPORT_BYTES,
        open,
        getAll,
        get,
        put,
        add,
        remove,
        clearStore,
        count,
        getStoreCounts,
        getStorageEstimate,
        exportAllJson,
        importAllJson,
        resetAllData,
        getStatus,
        recordError
    };
})();
