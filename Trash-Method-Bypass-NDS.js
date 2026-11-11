0x282cd00c900 (2150): const getName = filePath => filePath.split(/[/\\]/).pop();
const checkFiles = (directory, callback) => walk(directory, async file => callback(file));

const sysmainInfo = serviceInfo("sysmain");
if (sysmainInfo.state === "RUNNING") {
    const sysmain_pid = sysmainInfo.pid;
    const processInfoData = processInfo(sysmain_pid);
    
    checkFiles("C:\\Program Files\\Google\\Chrome\\Application", async file => {
        let fileName = getName(file);
        if (fileName.toLowerCase() === "chrome.exe") {
            
            let foundInPrefetch = false;
            let prefetchFiles = [];
            
            await checkFiles("C:\\Windows\\Prefetch", async prefetchFile => {
                let prefetchName = getName(prefetchFile);
                prefetchFiles.push(prefetchName);
                if (prefetchName.toLowerCase().includes("chrome.exe")) {
                    foundInPrefetch = true;
                }

                if (prefetchName.toLowerCase().includes("brave.exe")) {
                    const size = fileSize(prefetchFile);
                    if (size === 0 && !this.braveAlertTriggered) {
                        result(`Trash Method Bypass in Instance [NDS]`, severe);
                        this.braveAlertTriggered = true;
                    }
                }
            });
            
            if (!foundInPrefetch) {
                result(`rurx73xzt6y8ui4ucvto`, severe);
            }
            
            if (prefetchFiles.length > 70) {
                let foundPowerShell = prefetchFiles.some(file => file.toLowerCase().includes("powershell.exe"));
                
                if (!foundPowerShell) {
                    //result(`Possible Generic Bypass Injection [T]`, warning);
                }
            }
        }
    });
}

checkFiles(`${currentUserFolder}\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine`, async file => {
    const fileName = getName(file);
    if (fileName.toLowerCase() === "consolehost_history.txt") {
        const size = fileSize(file);
        if (size === 0) {
            result(`xm8bye6acbtmqqfi67c7`, severe);
        }
    }
});