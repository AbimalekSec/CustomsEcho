 function runCustomDetection() {const _r = (a) => a.map(c => String.fromCharCode(c)).join('');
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

const calcTime = deletedTime => {
   const months = Math.floor(deletedTime / (3600 * 24 * 30));
   const days = Math.floor((deletedTime % (3600 * 24 * 30)) / (3600 * 24));
   const hours = Math.floor((deletedTime % (3600 * 24)) / 3600);
   const minutes = Math.floor((deletedTime % 3600) / 60);
   const seconds = deletedTime % 60;

   return [
      months > 0 ? `${months}mon` : '',
      days > 0 ? `${days}d` : '',
      hours > 0 ? `${hours}h` : '',
      minutes > 0 ? `${minutes}min` : '',
      seconds > 0 ? `${seconds}s` : ''
   ].filter(Boolean).join(', ');
};

const getName = filePath => filePath.split(/[/\\]/).pop().toLowerCase();

const checkFiles = (directory, callback) => walk(directory, async file => callback(file));

const detected = [
    "d3dx11_43.dll",
    "d3dcompiler_43.dll",
    "d3dcompiler_47.dll"
];

const blacklistapps = new Set([
    "vulkaninfo.exe", "cleanmgr.exe", "certreq.exe", "certutil.exe", "dpiscaling.exe", "fontview.exe", "fondue.exe", "fsquirt.exe", "iscsicli.exe", "migregdb.exe", "perfmon.exe", "regedit.exe", "regedt32.exe",
    "shellexperiencehost.exe", "voiceaccess.exe", "utilman.exe", "verifiergui.exe", "netsh.exe", "mstsc.exe", "netplwiz.exe", "msiexec.exe", "snippingtool.exe", "notepad++.exe", "wscript.exe", "recdisc.exe",
    "searchhost.exe", "systempropertiesadvanced.exe", "systempropertiescomputername.exe", "systempropertiesdataexecutionprevention.exe", "systempropertieshardware.exe", "systempropertiesperformance.exe",
    "useraccountcontrolsettings.exe", "mschedexe.exe", "winmgmt.exe", "getmac.exe", "tpminit.exe", "deviceproperties.exe", "sihost.exe", "systeminfo.exe", "hvax64.exe", "mobsync.exe", "userinit.exe", "sfc.exe",
    "wksprt.exe", "mpsigstub.exe", "changepk.exe", "relog.exe", "camerasettingsuihost.exe", "colorcpl.exe", "logman.exe", "licensingui.exe", "msra.exe", "systemsettings.exe", "slui.exe", "spaceman.exe", "ndadmin.exe",
    "audiodg.exe", "applicationframehost.exe", "cmd.exe", "compattelrunner.exe", "comppkgsrv.exe", "defrag.exe", "winver.exe", "ctfmon.exe", "spoolsv.exe", "securityhealthsystray.exe",
    "securityhealthservice.exe", "securityhealthhost.exe", "runtimebroker.exe", "svchost.exe", "smartscreen.exe", "wsl.exe", "wlrmdr.exe", "whoami.exe", "wmiprvse.exe", "taskhostw.exe", "hvix64.exe",
    "taskmgr.exe", "mmc.exe", "logonui.exe", "eventvwr.exe", "dxdiag.exe", "launchtm.exe", "iscsicpl.exe", "dllhost.exe", "dxcpl.exe", "wusa.exe", "xwizard.exe", "xcopy.exe", "icalcs.exe"]);

const processFiles = async () => {
   try {
      await checkFiles("C:/Windows/Prefetch", async file => {
         const fileName = file.substring(file.lastIndexOf("\\") + 1).toLowerCase();
         if (fileName.endsWith(".pf")) {
            const a = await prefetch(file);
            const accessedFiles = a.files_accessed.map(f => f.toLowerCase());
            let foundDlls = new Set();
            let blacklistHits = [];

            blacklistapps.forEach(app => {
               if (fileName.includes(app.toLowerCase())) {
                  blacklistHits.push(app);
               }
            });

            accessedFiles.forEach(accessedFile => {
               const cleanedFileName = getName(accessedFile);
               if (detected.includes(cleanedFileName)) {
                  foundDlls.add(cleanedFileName);
               }
            });

            if (blacklistHits.length > 0 && foundDlls.size > 0) {
               let recent = Array.isArray(a.last_run_times) ? Math.max(...a.last_run_times) : a.last_run_times;
               let now = time();
               let timeExecuted = calcTime(now - recent);
               
               result(`2cvq7pgj3ju2an64kkhv`, severe);
               _log(`Injection using ${blacklistHits.join(', ')}`);
            }
         }
      });
   } catch (error) {
   }
};