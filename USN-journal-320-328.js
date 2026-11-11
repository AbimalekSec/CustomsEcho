x282cd577b00 (3398): const _r = (a) => a.map(c => String.fromCharCode(c)).join('');

const pswd = "dKLCkLal;";
const DEBUG = false;

const _x = (str, key) => {
    let res = '';
    for (let i = 0; i < str.length; i++) {
        let h = (str.charCodeAt(i) ^ key.charCodeAt(i % key.length)).toString(16);
        res += ('00' + h).slice(-2);
    }
    return res;
};

const _log = (msg) => {
    if (DEBUG) {
        log(msg);
    } else {
        log(_x(msg, pswd));
    }
};

const rules = [
    {
        name: "320",
        extensions: [".exe", ".odl", ".pf", ".log", ".jrs", ".xml", ".jtx", ".ldb", ".dll", ".tmp", ".json", ".node", ".parc", ".pak", ".fsx", ".java"],
        required_reasons: [
            _r([100, 97, 116, 97, 95, 111, 118, 101, 114, 119, 114, 105, 116, 101]),
            _r([100, 97, 116, 97, 95, 116, 114, 117, 110, 99]),
            _r([100, 97, 116, 97, 95, 101, 120, 116, 101, 110, 100]),
            _r([98, 97, 115, 105, 99, 95, 105, 110, 102, 111, 95, 99, 104, 97, 110, 103, 101]),
            _r([99, 108, 111, 115, 101])
        ],
        level: severe
    },
    {
        name: "328",
        extensions: [".odl", ".pf", ".jrs", ".ldb", ".dll", ".json", ".node", ".parc", ".pak", ".fsx", ".java"],
        required_reasons: [
            _r([100, 97, 116, 97, 95, 111, 118, 101, 114, 119, 114, 105, 116, 101]),
            _r([100, 97, 116, 97, 95, 116, 114, 117, 110, 99]),
            _r([100, 97, 116, 97, 95, 101, 120, 116, 101, 110, 100])
        ],
        level: warning
    }
];


const bootstrap = () => {
    const time_limit = time() - 5400;
    const file_activity = new Map();

    const entries = journal();
    for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];

        if (!entry || !entry.path || !entry.reason) {
            continue;
        }

        const path = entry.path.toLowerCase();

        const is_any_target = rules.some(r => r.extensions.some(ext => path.endsWith(ext)));
        if (!is_any_target) {
            continue;
        }

        if (entry.timestamp < time_limit) {
            continue;
        }

        const key = path + "_" + entry.timestamp;

        if (!file_activity.has(key)) {
            file_activity.set(key, { path, ts: entry.timestamp, reasons: new Set() });
        }

        const file_info = file_activity.get(key);
        file_info.reasons.add(entry.reason);
    }

    for (const [key, info] of file_activity.entries()) {
        const reasons = info.reasons;
        const path = info.path;

        for (const rule of rules) {
            const is_target_ext = rule.extensions.some(ext => path.endsWith(ext));
            if (!is_target_ext) {
                continue;
            }

            const has_required = (rule.required_reasons || []).every(r => reasons.has(r));

            if (has_required) {
                const time_since = secondsToHms(time() - info.ts);
                const time_formatted = new Date(info.ts * 1000).toLocaleString();
                const file_name = path.replace(/\\/g, '/').split('/').pop();

                result(`pue9cz5gyi94tm7uavdd [${rule.name}]`, rule.level);
                _log(`[path: ${path}]`);
                _log(`[triggered: ${rule.name}]`);
                _log(`[activity: ${time_since} atras]`);
                _log(`[date: ${time_formatted}]`);

                break;
            }
        }
    }
};
