 const yaraRules = `
rule hellomoto {
    strings:
        $c1 = {78 00 69 00 6E 00 70 00 75 00 74 00 31 00 5F 00 34 00 2E 00 64 00 6C 00 6C}
        $c2 = {44 00 33 00 44 00 43 00 4F 00 4D 00 50 00 49 00 4C 00 45 00 52 00 5F 00 34 00 33 00 2E 00 64 00 6C 00 6C}
        $c3 = {64 00 78 00 67 00 69 00 2E 00 64 00 6C 00 6C}
        $c4 = {44 00 58 00 43 00 6F 00 72 00 65 00 2E 00 64 00 6C 00 6C}
    condition:
        all of them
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

rule twadsax {
    strings:
        $c01 = {49 6E 70 75 74 20 79 6F 75 72 20 6B 65 79 3A 20}
    condition:
        all of them
}`;

const getName = filePath => {
    const fileNameWithExt = filePath.split(/[/\\]/).pop();
    if (fileNameWithExt.endsWith('.exe')) {
        return fileNameWithExt;
    } else if (fileNameWithExt.endsWith('.exe.dmp')) {
        return fileNameWithExt.replace('.dmp', '');
    } else if (fileNameWithExt.endsWith('.dmp')) {
        const parts = fileNameWithExt.split('.');
        if (parts.includes('exe')) {
            return parts.slice(0, parts.indexOf('exe') + 1).join('.');
        } else {
            return parts[0];
        }
    }
    return fileNameWithExt.split('.')[0]; 
};

const messages = {
    "twadsax": { message: "gpm4k45unk75cav4udcj [[${fileName}]]", priority: 1 },
    "ginn": { message: "cefg79h5vwqmiouthsys [[${fileName}]]", priority: 1 },
    "hellomoto": { message: "68udo5bmhzkgrkptmeqn [[${fileName}]]", priority: 0 }
};

const checkFiles = (directory, callback) =>
    walk(directory, async file => callback(file));

const processedFiles = new Set();
const processedResults = new Set();

checkFiles(`${currentUserFolder}\\AppData\\Local\\CrashDumps`, async file => {
    if (file.toLowerCase().includes("fivem")) return;
    let yaraResults;
    try {
        yaraResults = yara(file, yaraRules);
    } catch (e) {
        return;
    }

    if (!Array.isArray(yaraResults)) {
        return;
    }

    if (yaraResults.length === 0) {
        return;
    }

    let fileName = getName(file).toLowerCase();
    if (!processedFiles.has(fileName)) {
        processedFiles.add(fileName);

        let detectedRule = null;

        let detectedMessage =
            yaraResults.reduce((acc, rule) => {
                const msg = messages[rule];
                if (msg && (!acc || msg.priority > acc.priority)) {
                    detectedRule = rule;
                    return msg;
                }
                return acc;
            }, null)?.message || "Generic Cheat Detected";

        detectedMessage = detectedMessage.replace("${fileName}", fileName);

        let resultKey = `${detectedMessage} [T-M]`;

        if (!processedResults.has(resultKey)) {
            processedResults.add(resultKey);
            result(resultKey, severe);
        }
    }
});