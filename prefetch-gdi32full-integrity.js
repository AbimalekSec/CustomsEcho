const checkFiles = (directory, callback) => walk(directory, async file => callback(file));

const object = {
    required_modules: {
        "ctfmon.exe": ["gdi32full.dll"],
        "wermgr.exe": ["gdi32full.dll"],
        "runtimebroker.exe": ["gdi32full.dll"]
    },

    whitelist_experimental: [
        "chrome.exe",
        "ntfsdump.exe",
        "icacls.exe",
        "brave.exe",
        "braveupdateondemand.exe",
        "braveupdatebroker.exe",
        "sc.exe",
        "drvinst.exe",
        "dsmusertask.exe",
        "find.exe",
        "mprecovery.exe",
        "ngciso.exe",
        "powercfg.exe",
        "tracert.exe",
        "rundll32.exe",
        "securityhealthsetup.exe",
        "msedgewebview2.exe",
        "takeown.exe",
        "net1.exe",
        "label.exe",
        "check_for_64bit_visual_studio",
        "lpremove.exe",
        "opera.exe",
        "vgc.exe",
        "poqexec.exe",
        "fsutil.exe",
        "sonar.agssetup.exe",
        "goose-sqlite.exe",
        "ggtablemigrations.exe",
        "hostname.exe",
        "mountvol.exe",
        "chcp.com",
        "am_engine_patch",
        "am_base_patch1.exe",
        "curl.exe",
        "schtasks.exe",
        "dashost.exe",
        "op-msedgewebview2",
        "python.exe",
        "wsl.exe",
        "op-explorer.exe",
        "op-searchapp.exe",
        "reg.exe",
        "rg.exe",
        "sgrmbroker.exe",
        "svchost.exe",
        "smss.exe",
        "upfc.exe",
        "am_delta.exe",
        "cvtres.exe",
        "updateplatform.amd64fre.exe",
        "strings2.exe",
        "wevtutil.exe",
        "windows-kb",
        "ping.exe",
        "qualification_app.exe",
        "msedge.exe",
        "gldriverquery.exe",
        "fontdrvhost.exe",
        "compattelrunner.exe",
        "atieah64.exe",
        "wudfhost.exe",
        "nvoawrappercache.exe",
        "net.exe",
        "arp.exe",
        "am_delta_patch",
        "tiworker.exe",
        "cmd.exe",
        "bcdedit.exe"
    ],
    data: {}
}

const bootstrap = async () => {
    await checkFiles("C:/Windows/Prefetch", async file => {

        const file_name_full = file.substring(file.lastIndexOf("\\") + 1).toLowerCase();

        if (!file_name_full.endsWith(".pf")) 
            return;

        const app_name = file_name_full.replace(/-(\w+)\.pf$/, '').toLowerCase();
        
        let pf_data = null;
        try {
            pf_data = await prefetch(file);
        } catch (e) { return; }

        if (!pf_data || !pf_data.files_accessed) 
            return;

        const loaded_modules = pf_data.files_accessed.map(path => {
            const parts = path.split('\\');
            return parts[parts.length - 1].toLowerCase();
        });

        if (object.required_modules[app_name]) {
            
            const missing_modules = object.required_modules[app_name].filter(required_dll => {
                return !loaded_modules.includes(required_dll);
            });

            if (missing_modules.length > 0) {
                result(`i773fu87jzknj5u5t6de`, severe);
                
                object.data[app_name] = {
                    file: file,
                    missing: missing_modules,
                    detection_type: "integrity_check"
                };
            }
        } 
        else {
            const is_whitelisted = object.whitelist_experimental.some(ignored_term => 
                app_name.includes(ignored_term)
            );

            if (is_whitelisted) 
                return;

            const generic_check_dll = "gdi32full.dll";

            if (!loaded_modules.includes(generic_check_dll)) {
                
                result(`8ytbfayg6kueg5tv37ud`, severe);

                object.data[app_name] = {
                    file: file,
                    missing: [generic_check_dll],
                    detection_type: "generic_bypass_experimental"
                };
                
                log(file.toLowerCase())
            }
        }

    });
};