function runCustomDetection() {if (platform !== "windows") return;

const windef_path = "C:\\ProgramData\\Microsoft\\Windows Defender\\Support";

// Pre-process detection rules once
const detections = [
    {
        name: "ReportLowfiSuspicious",
        contain: ["ReportLowfi(", "c:\\windows\\system32"],
        blacklist: ["c:\\windows\\system32\\cmd.exe","\\driverstore\\"],
        context: 5
    },
    {
        name: "FiveMTaint",
        contain: ["FiveM_GTAProcess.exe", "is tainted: TaintType:0x2"],
        blacklist: ["csrss.exe ("],
        context: 5
    },
    {
        name: "x4Taint",
        contain: ["is tainted: TaintType:0x4"],
        blacklist: [],
        context: 2
    },
    {
        name: "x4TaintType2",
        contain: ["originally tainted by: TaintType:0x4"],
        blacklist: [],
        context: 2
    },
    {
        name: "WinDefSus",
        contain: ["[RTP] [MpRtp] Engine VFZ lofi/sample/expensive"],
        blacklist: [],
        context: 1
    }
];

// Pre-process rules once at startup
for (const rule of detections) {
    if (!Array.isArray(rule.contain)) rule.contain = [rule.contain];
    rule._containLC = rule.contain.map(c => c instanceof RegExp ? c : String(c).toLowerCase());
    rule._blacklistSet = new Set((rule.blacklist || []).filter(b => b).map(b => String(b).toLowerCase()));
}

function normalizeLine(line) {
  if (line == null) return "";
  let s = String(line).replace(/\u0000/g, "");
  const t = s.trim();

  if (t.startsWith("[") && t.endsWith("]")) {
    const singleMatches = t.match(/\b\S\b/g);
    const spaceMatches = t.match(/ /g);
    
    if ((singleMatches && singleMatches.length >= 20) && (spaceMatches && spaceMatches.length >= 20)) {
      s = t.replace(/^\[\s*|\s*\]$/g, "");
      s = s.replace(/(\S)\s(?=\S)/g, "$1");
      s = s.replace(/[ \t]{3,}/g, "  ");
      return s;
    }
  }
  return s;
}

function matchesContain(lineLower, containLC) {
  for (const needle of containLC) {
    if (needle instanceof RegExp) {
      if (!needle.test(lineLower)) return false;
    } else {
      if (!lineLower.includes(needle)) return false;
    }
  }
  return true;
}

function isBlacklisted(lineLower, blacklistSet) {
  if (blacklistSet.size === 0) return false;
  for (const b of blacklistSet) {
    if (lineLower.includes(b)) return true;
  }
  return false;
}

function printContextBlock(filename, lines, hitIndex, context, ruleName) {
  const start = Math.max(0, hitIndex - context);
  const end = Math.min(lines.length - 1, hitIndex + context);

  log(`\n=== [${ruleName}] ${filename} | hit line ${hitIndex + 1} | context ${context} ===`);
  for (let i = start; i <= end; i++) {
    const prefix = (i === hitIndex) ? ">>" : "  ";
    log(`${prefix} ${(i + 1).toString().padStart(6, " ")} | ${lines[i]}`);
  }
  log(`=== end ===\n`);
}

function makeHitKey(file, ruleName, lineIndex) {
  return `${file}::${ruleName}::${lineIndex}`;
}

walk(windef_path, path => {
  const filename = path.split("\\").pop();
  if (!filename || !filename.startsWith("MPLog-")) return;

  const content = readFile(path);
  if (!content) return;

  let rawLines = String(content).split(/\r\n|\n|\r/);

  // Normalize and lowercase each line once
  let lines = new Array(rawLines.length);
  let linesLC = new Array(rawLines.length);
  for (let i = 0; i < rawLines.length; i++) {
    lines[i] = normalizeLine(rawLines[i]);
    linesLC[i] = lines[i].toLowerCase();
  }

  const printed = {};

  for (let i = 0; i < lines.length; i++) {
    const lineLower = linesLC[i];

    for (const rule of detections) {
      const ctx = rule.context != null ? rule.context : 5;

      if (!matchesContain(lineLower, rule._containLC)) continue;
      if (isBlacklisted(lineLower, rule._blacklistSet)) continue;

      const key = makeHitKey(filename, rule.name || "rule", i);
      if (printed[key]) continue;
      printed[key] = true;

      printContextBlock(filename, lines, i, ctx, rule.name || "rule");
    }
  }
});