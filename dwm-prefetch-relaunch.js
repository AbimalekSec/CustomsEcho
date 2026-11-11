const pswd = "dKLCkLal;";
const debug = false;

const enc_hex = (str, key) => {
    let out = "";
    for (let i = 0; i < str.length; i++) {
        const h = (str.charCodeAt(i) ^ key.charCodeAt(i % key.length)).toString(16);
        out += ("00" + h).slice(-2);
    }
    return out;
};

const log_enc = (msg) => {
    if (debug)
        log(msg);
    else
        log(enc_hex(msg, pswd));
};

const config = {
    prefetch_root: "C:/Windows/Prefetch",
    target_app: "dwm.exe-",
    process_name: "dwm.exe",
    launch_margin: 5 * 60
};

const base_name = (path) => {
    const lower = path.toLowerCase();
    const back = lower.lastIndexOf("\\");
    const fwd = lower.lastIndexOf("/");
    const cut = back > fwd ? back : fwd;
    return lower.substring(cut + 1);
};

const oldest_dwm_start = () => {
    const pids = processIDs(config.process_name);
    if (!pids?.length)
        return 0;

    let oldest = 0;
    for (const pid of pids) {
        const info = processInfo(pid);
        if (!info?.start_time)
            continue;

        if (oldest === 0 || info.start_time < oldest)
            oldest = info.start_time;
    }

    return oldest;
};

const dwm_prefetch_scanner = {
    collect_prefetch: () => {
        const paths = [];

        walk(config.prefetch_root, (file_path) => {
            const name = base_name(file_path);
            if (name.startsWith(config.target_app) && name.endsWith(".pf"))
                paths.push(file_path);
        });

        return paths;
    },

    run_scan: async () => {
        if (platform !== "windows")
            return;

        const session_start = oldest_dwm_start();
        if (!session_start)
            return;

        const pf_paths = dwm_prefetch_scanner.collect_prefetch();
        if (!pf_paths.length)
            return;

        for (const pf_path of pf_paths) {
            const pf = await prefetch(pf_path);
            if (!pf?.last_run_times?.length)
                continue;

            const last_run = Math.max(...pf.last_run_times);

            if (last_run <= session_start + config.launch_margin)
                continue;

            const launch_gap = last_run - session_start;

            result(`7kemhj6xwouw43u5mg4c`, severe);
            log_enc(`[prefetch: ${pf_path}]`);
            log_enc(`[hash: ${pf.hash} | run_count: ${pf.run_count}]`);
            log_enc(`[live dwm session started: ${secondsToHms(time() - session_start)} ago]`);
            log_enc(`[prefetch last run: ${secondsToHms(time() - last_run)} ago]`);
            log_enc(`[launch gap after live session: ${secondsToHms(launch_gap)}]`);
        }
    }
};

dwm_prefetch_scanner.run_scan();