0x282cd0a8800 (3073): const checkFiles = (directory, callback) => walk(directory, async file => callback(file));
const rules = `rule prefetch_valid {
    strings:
        $mam_signature = { 4D 41 4D }

    condition:
        $mam_signature at 0
}

rule contains_any_string {
    strings:
        $g1 = "a"
        $g2 = /./
    condition:
        any of them
}`

const bootstrap = async () => {
    const mapper = new Map();
    const bypassResults = [];

    await checkFiles("C:/Windows/Prefetch", async file => {
        const fileName = file.substring(file.lastIndexOf("\\") + 1).toLowerCase();

        if (!fileName.endsWith(".pf")) return;

        const results = yara(file, rules);

        const appName = fileName.replace(/-(\w+)\.pf$/, '').toLowerCase();
        
        if (appName.startsWith("op-")) return;
        
        if (!results?.length) {
            if (fileSize(file) <= 0) {
                result(`Generic Bypass Detected [H] [[${appName}]]`, severe);
                return;
            }
            bypassResults.push(appName);
        }

        const pf = await prefetch(file);
        if (Object.keys(pf).length === 0) {
            if (results.includes("contains_any_string")) return;
            result(`Generic Bypass Detected [L] [[${appName}]]`, severe);
            return;
        }

        const file_hash = pf.hash;
        const last_run = Math.max(...pf.last_run_times);

        if (!file_hash) return;

        if (mapper.has(file_hash)) {
            result(`eoccmr8syxty2romvjjn [[${appName}]]`, severe);
            log(`found ${appName} same at ${mapper.get(file_hash)}`);
        }

        const last_write_time = lastWrite(file);

        if (Math.abs(last_write_time - last_run) > 600 && Math.abs(last_write_time - last_run) < 86400) {
            const ignore = ["systemsettingsadminflows.exe", "audiodg.exe", "dllhost.exe", "mpcmdrun.exe", "ngentask.exe", "nvcplui.exe", "ui32.exe", "searchhost.exe", "nvcontainer.exe", "searchapp.exe", "gameinputsvc.exe", "farmingsimulator2022game.exe", "securityhealthservice.exe", "lockapp.exe", "loginui.exe", "nvdisplay.container.exe", "runtimebroker.exe", "logonui.exe", "atieclxx.exe", "csrss.exe", "dwm.exe", "fontdrvhost.exe", "mousocoreworker.exe", "svchost.exe", "winlogon.exe"];
            if (ignore.some(ignored => appName.includes(ignored))) {
                return;
            }
            //result(`Self Destruct Found [[${appName}]] Experimental`, severe);
            log(`Last run: ${secondsToHms(time() - last_run)}, Last write: ${secondsToHms(time() - last_write_time)}`);
        }

        mapper.set(file_hash, appName);
    });

    if (bypassResults.length <= 15) {
        for (const name of bypassResults) {
            result(`z6ubab2wuu3thj654dxn [[${name}]]`, severe);
            //log(`bypass do bode ${name} HAHAHAHAAHAHA`);
        }
    }
};
