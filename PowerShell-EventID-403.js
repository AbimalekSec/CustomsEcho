 if (fileSize("C:\\Users\\admin\\Music\\hello.py") == 0){return}
log("Test Running")

if (platform !== "windows") {
    return;
}

const EVTX_PATH = "C:\\Windows\\System32\\winevt\\Logs\\Windows PowerShell.evtx";
const TARGET_EVENT_ID = 403;

// Set to 0 to log every 403 event.
// Keep this limited while testing so it does not spam your scan output.
const MAX_LOGS = 100;

function safeString(v) {
    if (v === undefined || v === null) return "";
    if (typeof v === "string") return v;
    if (typeof v === "number" || typeof v === "boolean") return String(v);

    try {
        return JSON.stringify(v);
    } catch (e) {
        return String(v);
    }
}

function cleanText(v, maxLen) {
    let s = safeString(v)
        .replace(/\r?\n/g, " ")
        .replace(/\s+/g, " ")
        .trim();

    if (maxLen && s.length > maxLen) {
        s = s.substring(0, maxLen) + "...";
    }

    return s;
}

function getNested(obj, path) {
    try {
        const parts = path.split(".");
        let cur = obj;

        for (let i = 0; i < parts.length; i++) {
            if (cur === undefined || cur === null) return "";
            cur = cur[parts[i]];
        }

        return cur;
    } catch (e) {
        return "";
    }
}

function deepFindKey(obj, wantedKeys) {
    if (obj === undefined || obj === null) return "";

    if (typeof obj !== "object") return "";

    for (const key in obj) {
        if (!Object.prototype.hasOwnProperty.call(obj, key)) continue;

        const lower = String(key).toLowerCase();

        for (let i = 0; i < wantedKeys.length; i++) {
            if (lower === wantedKeys[i].toLowerCase()) {
                return obj[key];
            }
        }
    }

    for (const key in obj) {
        if (!Object.prototype.hasOwnProperty.call(obj, key)) continue;

        const val = obj[key];

        if (val && typeof val === "object") {
            const found = deepFindKey(val, wantedKeys);
            if (found !== "") return found;
        }
    }

    return "";
}

function extractEventId(entry) {
    const direct = deepFindKey(entry, [
        "event_id",
        "eventid",
        "EventID",
        "Id",
        "id"
    ]);

    if (typeof direct === "number") return direct;

    if (typeof direct === "string") {
        const m = direct.match(/\d+/);
        return m ? Number(m[0]) : 0;
    }

    if (direct && typeof direct === "object") {
        const possibleValues = [
            direct.Value,
            direct.value,
            direct.Text,
            direct.text,
            direct._text,
            direct["#text"],
            direct["_"],
            direct["$"]
        ];

        for (let i = 0; i < possibleValues.length; i++) {
            const v = possibleValues[i];
            if (v === undefined || v === null) continue;

            const m = safeString(v).match(/\d+/);
            if (m) return Number(m[0]);
        }

        const raw = safeString(direct);
        const m = raw.match(/\d+/);
        return m ? Number(m[0]) : 0;
    }

    return 0;
}

function extractTime(entry) {
    let t =
        getNested(entry, "Event.System.TimeCreated.SystemTime") ||
        getNested(entry, "System.TimeCreated.SystemTime") ||
        getNested(entry, "TimeCreated.SystemTime") ||
        deepFindKey(entry, [
            "timestamp",
            "time",
            "TimeCreated",
            "SystemTime",
            "EventTime"
        ]);

    if (t && typeof t === "object") {
        t =
            t.SystemTime ||
            t.systemTime ||
            t.Value ||
            t.value ||
            t["#text"] ||
            safeString(t);
    }

    return cleanText(t, 120);
}

function extractProvider(entry) {
    let p =
        getNested(entry, "Event.System.Provider.Name") ||
        getNested(entry, "System.Provider.Name") ||
        getNested(entry, "Provider.Name") ||
        deepFindKey(entry, [
            "provider_name",
            "ProviderName",
            "Provider",
            "source",
            "Source"
        ]);

    if (p && typeof p === "object") {
        p =
            p.Name ||
            p.name ||
            p.Value ||
            p.value ||
            p["#text"] ||
            safeString(p);
    }

    return cleanText(p, 120);
}

function extractComputer(entry) {
    let c =
        getNested(entry, "Event.System.Computer") ||
        getNested(entry, "System.Computer") ||
        deepFindKey(entry, [
            "computer",
            "Computer",
            "ComputerName",
            "computer_name"
        ]);

    return cleanText(c, 120);
}

function extractEventDataMap(entry) {
    const map = {};

    const possible =
        getNested(entry, "Event.EventData.Data") ||
        getNested(entry, "Event.UserData.Data") ||
        getNested(entry, "EventData.Data") ||
        getNested(entry, "UserData.Data") ||
        getNested(entry, "EventData") ||
        getNested(entry, "UserData") ||
        "";

    if (!possible) return map;

    if (Array.isArray(possible)) {
        possible.forEach((item, index) => {
            if (item && typeof item === "object") {
                const name =
                    item.Name ||
                    item.name ||
                    item["@Name"] ||
                    item["Name"] ||
                    ("Data" + index);

                const value =
                    item.Value ||
                    item.value ||
                    item.Text ||
                    item.text ||
                    item._text ||
                    item["#text"] ||
                    item["_"] ||
                    safeString(item);

                map[String(name)] = cleanText(value, 2000);
            } else {
                map["Data" + index] = cleanText(item, 2000);
            }
        });
    } else if (typeof possible === "object") {
        for (const key in possible) {
            if (!Object.prototype.hasOwnProperty.call(possible, key)) continue;
            map[key] = cleanText(possible[key], 2000);
        }
    }

    return map;
}

function extractMessage(entry) {
    const msg =
        entry.message ||
        entry.Message ||
        entry.rendered_message ||
        entry.RenderedMessage ||
        entry.description ||
        entry.Description ||
        "";

    return cleanText(msg, 2000);
}

function normalizeParsed(parsed) {
    if (!parsed) return [];

    if (Array.isArray(parsed)) return parsed;

    if (parsed.events && Array.isArray(parsed.events)) return parsed.events;
    if (parsed.Events && Array.isArray(parsed.Events)) return parsed.Events;
    if (parsed.records && Array.isArray(parsed.records)) return parsed.records;
    if (parsed.Records && Array.isArray(parsed.Records)) return parsed.Records;

    return [parsed];
}

function logPowerShell403() {
    let parsed;

    try {
        parsed = parseEVTX(EVTX_PATH);
    } catch (err) {
        log("[PS403] Failed to parse EVTX: " + safeString(err.message || err));
        return;
    }

    const entries = normalizeParsed(parsed);

    log("[PS403] Parsed entries from Windows PowerShell.evtx: " + entries.length);

    if (entries.length === 0) {
        log("[PS403] No entries found.");
        return;
    }

    const hits = [];

    entries.forEach(entry => {
        const id = extractEventId(entry);

        if (id === TARGET_EVENT_ID) {
            hits.push(entry);
        }
    });

    hits.sort((a, b) => {
        const ta = new Date(extractTime(a)).getTime() || 0;
        const tb = new Date(extractTime(b)).getTime() || 0;
        return tb - ta;
    });

    log("[PS403] Found PowerShell EventID 403 entries: " + hits.length);

    if (hits.length === 0) {
        log("[PS403] Debug first parsed event keys: " + cleanText(Object.keys(entries[0]).join(", "), 500));
        log("[PS403] Debug first parsed event raw: " + cleanText(