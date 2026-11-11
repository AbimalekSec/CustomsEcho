const rules = `
rule VM {
    strings: 
    $s1 = {63 00 6D 00 64 00 2E 00 65 00 78 00 65}
    $s2 = {63 6D 64 2E 65 78 65}
    
    $v1 = {2f 43 3a 5c}
    
    $z1 = {44 69 73 63 6f 72 64}
    $z2 = {53 70 6f 74 69 66 79}
    $z3 = {46 69 76 65 4d}
    $z4 = {6f 62 73 36 34}
    condition:
        1 of ($z*) and 1 of ($v*) and 1 of ($s*)
        
}`

const scan = (directory, callback) => walk(directory, async file => callback(file));

const paths = [
    `C:/Users`,
    `C:/ProgramData/Microsoft/Windows/Start Menu/Programs`,
];

const limit = async (path) => {
    const bytes = await fileSize(path);
    return bytes > 1 && bytes <= 500000;
};

const bootstrap = (directories) => {
    for (const dirs of directories) {
        scan(dirs, async file => {

            if (!(await limit(file))) return;

            if (!file.endsWith(".lnk")) 
            return;
            
            const results = yara(file, rules);
            if (results?.length) {
                const item = file.split(/[/\\]/).pop().toLowerCase();
                result(`db5psmefzx8weavh4ve6`, severe);
                log(`Babaca ta usando [${item}] achando que Ã© esperto`);
            }
        });
    }
};