 function runCustomDetection() {const rules = `rule bitchass {
    strings:
        $u1 = "import java.util.*;"
        $u2 = "byte[] payload = url.openStream().readAllBytes();"
    condition:
         all of them
}

rule bcascas {
    strings:
        $u1 = "import java.util.*;"
        $u2 = "URL url = URI.create("
    condition:
         all of them
}

rule bfgasgc {
    strings:
        $u1 = "Nal Windows Driver Unload: Starting"
        $u2 = "iqvw64e.pdb"
        $u3 = "MmUnmapIoSpace"
    condition:
         all of them
}`

const scan = (directory, callback) => walk(directory, async file => callback(file));
const path_ignore = [
    "WinSxS",
    "Cache_Data",
    "PDFelement11",
    "CrossFire BR",
    "assettocorsa",
    "PummelParty_Data",
    "\\Copilot\\service\\dist",
    "WindowsApps"
];

const object = {};

const paths = [
    `${currentUserFolder}\\AppData\\Local\\Temp`,
    `C:\\Windows\\System32`,
    `C:\\Windows\\SysWOW64`,
    `C:\\Windows\\Temp`,
    `G:/`,
    `H:/`,
    `J:/`,
    `K:/`,
    `L:/`,
    `M:/`,
    `N:/`,
    `O:/`,
    `P:/`,
    `Q:/`,
    `R:/`,
    `S:/`,
    `T:/`,
    `U:/`,
    `V:/`,
    `W:/`,
    `X:/`,
    `Y:/`,
    `z:/`,

];

const limit = async (path) => {
    const bytes = await fileSize(path);
    return bytes > 3000 && bytes <= 37568 ;
};

const bootstrap = (directories) => {
    for (const dirs of directories) {
        scan(dirs, async file => {
            if (path_ignore.some(ignorePath => file.includes(ignorePath))) return;

            if (!(await limit(file))) return;

            if (!file.endsWith(".gz")
            && !file.endsWith(".js")
            && !file.endsWith(".db")
            && !file.endsWith(".mo")
            && !file.endsWith(".old")
            && !file.endsWith(".exe")
            && !file.endsWith(".etl")
            && !file.endsWith(".pdb")
            && !file.endsWith(".bin")
            && !file.endsWith(".tmp")
            && !file.endsWith(".dat")
            && !file.endsWith(".ocx")
            && !file.endsWith(".mui")
            && !file.endsWith(".txt")
            && !file.endsWith(".log")
            && !file.endsWith(".map")
            && !file.endsWith(".toc")
            && !file.endsWith(".ini")
            && !file.endsWith(".dmp")
            && !file.endsWith(".lng")
            && !file.endsWith(".wcx")
            && !file.endsWith(".tmp")
            && !file.endsWith(".blb")
            && !file.endsWith(".jrs")
            && !file.endsWith(".pnf")
            && !file.endsWith(".pak")
            && !file.endsWith(".cfg")
            && !file.endsWith(".xml")
            && !file.endsWith(".spa")
            && !file.endsWith(".dll")
            && !file.endsWith(".ico")
            && !file.endsWith(".ttf")
            && !file.endsWith(".sig")
            && !file.endsWith(".sys")
            && !file.endsWith(".gfx")
            && !file.endsWith(".cpl")
            && !file.endsWith(".odl")
            && !file.endsWith(".idl")
            && !file.endsWith(".fbx")
            && !file.endsWith(".xsd")
            && !file.endsWith(".vdf")
            && !file.endsWith(".ldb")
            && !file.endsWith(".bdic")
            && !file.endsWith(".java")
            && !file.endsWith(".parc")
            && !file.endsWith(".info")
            && !file.endsWith(".nvph")
            && !file.endsWith(".open")
            && !file.endsWith(".asar")
            && !file.endsWith(".node")
            && !file.endsWith(".json")
            && !file.endsWith(".meta")
            && !file.endsWith(".effect")
            && !file.endsWith(".tflite")
            && !file.endsWith(".nvlgstg")
            && !file.endsWith(".manifest")
            && !file.endsWith(".fingerprint")
            && file.includes(".")) 
            return;
            
            const results = yara(file, rules);
            if (results?.length) {
                const item = file.split(/[/\\]/).pop().toLowerCase();
                if(!object[item]) object[item] = [];
                result(`upmsb5gf8ajuvddjkei5 [[${item}]]`, severe);
                
               object[item] = {
                    directory: file,
                    sha: sha1(file),
                    pe: pe(file)
                }
                
                log(object[item])
            }
        });
    }
};