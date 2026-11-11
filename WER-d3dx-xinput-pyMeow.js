function runCustomDetection() {const yaraRules = `rule troia {
    strings:
        $c1 = "d3dx11_43.dll" nocase wide
        $c2 = "d3dx9_43.dll" nocase wide
    condition:
        any of them
}

rule ginn {
    strings:
        $c1 = {64 00 33 00 64 00 31 00 31 00 2E 00 64 00 6C 00 6C}
        $c2 = {78 00 69 00 6E 00 70 00 75 00 74 00 31 00 5F 00 34 00 2E 00 64 00 6C 00 6C}
        $c3 = {70 00 79 00 4D 00 65 00 6F 00 77 00 2E 00 70 00 79 00 64}
        $c4 = {64 00 78 00 63 00 6F 00 72 00 65 00 2E 00 64 00 6C 00 6C}
    condition:
        all of them
}

rule xaapgs {
    strings:
        $c1 = "xinput1_4.dll" nocase wide
        $c2 = "Normaliz.dll" nocase wide
        $c3 = "VCRUNTIME140_1.dll" nocase wide
        $c4 = "MSVCP140.dll" nocase wide
    condition:
        all of them
}`

const whitelist = ["fc25.exe", "facelit", "rdr2.exe", "lego dc super-vi", "batmanoriginsonl", "batmanorigins.ex", "nsunsc.exe", "eldenring.exe", "blacksquadgame.e", "fifa14.exe", "rocketleague.exe", "bloodstrike.exe", "blitz-csgo-exter", "ue4-shootergame", "nvcontainer.exe", "gta", "pointblank.exe", "witcher3.exe", "dayz", "palworld-win64-s", "pathofexilesteam", "rerev2.exe", "tlou-i-l.exe", "darksoulsiii.exe", "deceit.exe", "deltaforceclient", "farcry4.exe", "gta5.exe", "acs.exe", "tlou-i.exe", "dyinglightgame.e"];

const getName = filePath => filePath.split(/[/\\]/).pop();

const getFolder = filePath => {
    let folderParts = filePath.replace(/[/\\][^/\\]*$/, "").split(/[/\\]/); 
    let lastFolder = folderParts.pop();

    if (lastFolder.startsWith("NonCritical_") || lastFolder.startsWith("Critical_")) {
        return null;
    }

    let match = lastFolder.match(/^[^_]+_([^_]+)_/);
    return match ? match[1].toLowerCase() : null;
};

const checkFiles = (directory, callback) => {
    walk(directory, async file => {
        await callback(file);
    });
};

const processedResults = new Set();

checkFiles(`C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive`, async file => {
    let lowerPath = file.toLowerCase();
    if (whitelist.some(name => lowerPath.includes(name))) {
        return;
    }

    let yaraResults = yara(file, yaraRules);
    let fileName = getName(file);
    let folderName = getFolder(file);

    if (folderName === null || folderName === "") {
        return;
    }

    let resultKey = `ar7pxvjta9mi9wbfs8ec [[${folderName}]] c8t4s76u8kw9wkacj2bi`;

    if (yaraResults.length > 0 && !processedResults.has(resultKey)) {
        processedResults.add(resultKey);
        result(resultKey, severe);
    }
});