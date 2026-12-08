(() => {
    "use strict";

    // =========================================================================
    // WIFINEXUS PHYSICAL ESP32 WEB SERIAL TRANSPORT (115200 baud, @WNX: JSON)
    // Connects Chrome/Edge directly to the physical ESP32 over USB — zero server.
    // =========================================================================

    const WNX_PREFIX = "@WNX:";
    const BAUD_RATE = 115200;

    class Esp32SerialClient {
        constructor() {
            this.port = null;
            this.reader = null;
            this.writer = null;
            this.readLoopPromise = null;
            this.connected = false;
            this.connecting = false;
            this.lastSnapshot = null;
            this.commandHistory = [];
            this.nextCmdSeq = 1;
            this.pendingAck = null;
            this.listeners = {
                snapshot: [],
                status: [],
                ack: [],
                log: []
            };
        }

        isSupported() {
            return typeof navigator !== "undefined" && "serial" in navigator;
        }

        on(eventName, fn) {
            if (this.listeners[eventName]) {
                this.listeners[eventName].push(fn);
            }
        }

        emit(eventName, payload) {
            const list = this.listeners[eventName] || [];
            for (const fn of list) {
                try {
                    fn(payload);
                } catch (err) {
                    console.error(`[ESP32-SERIAL] Listener error (${eventName}):`, err);
                }
            }
        }

        log(level, component, message) {
            const now = new Date();
            const ts = now.toISOString().replace("T", " ").slice(0, 19);
            this.emit("log", { timestamp: ts, level, component, message });
        }

        async tryAutoReconnect() {
            if (!this.isSupported() || this.connected || this.connecting) return false;
            try {
                const ports = await navigator.serial.getPorts();
                if (ports && ports.length > 0) {
                    return await this.openPort(ports[0]);
                }
            } catch (_) {
                // Ignore auto-reconnect failures when no USB device is attached
            }
            return false;
        }

        async connect() {
            if (!this.isSupported()) {
                throw new Error("Web Serial is not supported in this browser. Open this link in Google Chrome or Microsoft Edge.");
            }
            if (this.connected) return true;
            // Filter to real ESP32 USB-to-UART chips so Linux ttyS0..ttyS31 and Bluetooth devices don't clutter the picker
            const espFilters = [
                { usbVendorId: 0x10C4 }, // Silicon Labs CP2102 / CP2104
                { usbVendorId: 0x1A86 }, // WCH CH340 / CH341 / CH9102
                { usbVendorId: 0x0403 }, // FTDI FT232
                { usbVendorId: 0x303A }, // Espressif native USB
                { usbVendorId: 0x067B }  // Prolific PL2303
            ];
            const port = await navigator.serial.requestPort({ filters: espFilters });
            return await this.openPort(port);
        }

        async openPort(port) {
            if (!port) return false;
            this.connecting = true;
            this.emit("status", { connected: false, connecting: true });
            try {
                if (this.port && this.port !== port) {
                    await this.disconnect();
                }
                await port.open({ baudRate: BAUD_RATE });
                this.port = port;
                this.connected = true;
                this.connecting = false;
                this.writer = port.writable.getWriter();

                this.log("INFO", "ESP32-USB", "Physical ESP32 connected via USB Serial (115200 baud)");
                this.emit("status", { connected: true, connecting: false });

                this.readLoopPromise = this.startReadLoop(port);

                // Request immediate hardware snapshot after UART stabilizes
                setTimeout(() => {
                    if (this.connected) {
                        this.sendRaw("SYNC").catch(() => {});
                    }
                }, 300);
                return true;
            } catch (err) {
                this.connecting = false;
                this.connected = false;
                this.port = null;
                this.emit("status", { connected: false, connecting: false, error: err.message });
                throw err;
            }
        }

        async disconnect() {
            const wasConnected = this.connected;
            this.connected = false;
            this.connecting = false;
            if (this.pendingAck) {
                clearTimeout(this.pendingAck.timer);
                this.pendingAck.reject(new Error("ESP32 USB disconnected"));
                this.pendingAck = null;
            }
            try {
                if (this.reader) {
                    await this.reader.cancel();
                    this.reader.releaseLock();
                }
            } catch (_) {}
            this.reader = null;

            try {
                if (this.writer) {
                    this.writer.releaseLock();
                }
            } catch (_) {}
            this.writer = null;

            try {
                if (this.port) {
                    await this.port.close();
                }
            } catch (_) {}
            this.port = null;
            this.lastSnapshot = null;

            if (wasConnected) {
                this.log("WARN", "ESP32-USB", "Physical ESP32 USB disconnected");
            }
            this.emit("status", { connected: false, connecting: false });
        }

        async startReadLoop(port) {
            const decoder = new TextDecoder();
            let buffer = "";
            try {
                while (port.readable && this.connected) {
                    this.reader = port.readable.getReader();
                    try {
                        while (true) {
                            const { value, done } = await this.reader.read();
                            if (done) break;
                            if (value) {
                                buffer += decoder.decode(value, { stream: true });
                                let nl;
                                while ((nl = buffer.indexOf("\n")) !== -1) {
                                    const line = buffer.slice(0, nl).replace(/\r$/, "").trim();
                                    buffer = buffer.slice(nl + 1);
                                    if (line) {
                                        this.handleIncomingLine(line);
                                    }
                                }
                            }
                        }
                    } finally {
                        try {
                            this.reader.releaseLock();
                        } catch (_) {}
                        this.reader = null;
                    }
                }
            } catch (err) {
                if (this.connected) {
                    this.log("ERROR", "ESP32-USB", `Serial read interrupted: ${err.message || err}`);
                }
            } finally {
                if (this.connected) {
                    await this.disconnect();
                }
            }
        }

        handleIncomingLine(line) {
            const idx = line.indexOf(WNX_PREFIX);
            if (idx === -1) {
                return;
            }
            const jsonPart = line.slice(idx + WNX_PREFIX.length).trim();
            let msg;
            try {
                msg = JSON.parse(jsonPart);
            } catch (_) {
                return;
            }

            if (msg.type === "snapshot") {
                this.lastSnapshot = msg;
                this.emit("snapshot", msg);
            } else if (msg.type === "ack") {
                this.emit("ack", msg);
                if (this.pendingAck && (!this.pendingAck.cmd || this.pendingAck.cmd === msg.cmd)) {
                    const pending = this.pendingAck;
                    this.pendingAck = null;
                    clearTimeout(pending.timer);
                    const latencyMs = Date.now() - pending.startedAt;
                    this.recordCommandHistory(pending.cmd, pending.trigger, msg, latencyMs);
                    if (msg.ok) {
                        pending.resolve({ ...msg, latencyMs });
                    } else {
                        const err = new Error(msg.error || `ESP32 refused ${pending.cmd}`);
                        err.payload = msg;
                        err.latencyMs = latencyMs;
                        pending.reject(err);
                    }
                }
            }
        }

        recordCommandHistory(cmd, trigger, msg, latencyMs) {
            const now = new Date().toISOString().replace("T", " ").slice(0, 19);
            const alertOn = Boolean(msg && msg.alertActive);
            this.commandHistory.unshift({
                commandId: this.nextCmdSeq++,
                command: cmd,
                triggerSource: trigger || "ADMIN",
                deliveryStatus: msg && msg.ok ? "ACKNOWLEDGED" : "REFUSED",
                ackMessage: (msg && (msg.ack || msg.error)) || "-",
                redLedState: alertOn ? "ON" : "OFF",
                greenLedState: alertOn ? "OFF" : "ON",
                buzzerState: msg && msg.buzzerActive ? "ON" : "OFF",
                errorDetails: msg && !msg.ok ? (msg.error || "") : "",
                latencyMs,
                sentAt: now
            });
            if (this.commandHistory.length > 40) {
                this.commandHistory.length = 40;
            }
        }

        async sendRaw(line) {
            if (!this.connected || !this.writer) {
                throw new Error("Physical ESP32 is not connected via USB. Click 'Connect ESP32 (USB)' first.");
            }
            const encoded = new TextEncoder().encode(line + "\n");
            await this.writer.write(encoded);
        }

        async sendCommand(cmdLine, expectedCmd = null, trigger = "ADMIN", timeoutMs = 4500) {
            if (!this.connected || !this.writer) {
                throw new Error("Physical ESP32 is not connected via USB. Click 'Connect ESP32 (USB)' first.");
            }
            const cmdName = expectedCmd || cmdLine.split(":")[0].toUpperCase();

            // Cancel any stale pending promise
            if (this.pendingAck) {
                clearTimeout(this.pendingAck.timer);
                this.pendingAck.reject(new Error("Superseded by newer command"));
                this.pendingAck = null;
            }

            const startedAt = Date.now();
            return new Promise(async (resolve, reject) => {
                const timer = setTimeout(() => {
                    if (this.pendingAck && this.pendingAck.startedAt === startedAt) {
                        this.pendingAck = null;
                        this.recordCommandHistory(cmdName, trigger, { ok: false, error: "ACK timeout" }, Date.now() - startedAt);
                        reject(new Error(`Timed out waiting for ESP32 hardware ACK for ${cmdName}`));
                    }
                }, timeoutMs);

                this.pendingAck = { cmd: cmdName, trigger, startedAt, timer, resolve, reject };
                try {
                    await this.sendRaw(cmdLine);
                } catch (err) {
                    clearTimeout(timer);
                    this.pendingAck = null;
                    reject(err);
                }
            });
        }
    }

    window.WifinexusEspSerial = new Esp32SerialClient();
})();
