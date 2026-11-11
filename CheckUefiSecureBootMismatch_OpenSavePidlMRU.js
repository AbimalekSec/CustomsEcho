// CheckUefiSecureBootMismatch + OpenSavePidlMRU EFI Artifact Check [BP]
//
// Combined detections:
//   1. SecureBoot registry / firmware mismatch
//   2. Suspicious EFI / bootkit / cheat-related artifacts in OpenSavePidlMRU
//
// Rules:
//   - performPS / performCommand only collect raw data.
//   - JavaScript performs all parsing and detection logic.
//   - Generic .efi artifacts are warnings unless they corroborate a SecureBoot mismatch.
// â
0x282cd45bf89 (8192): 

var CHECK_NAME = "CheckUefiSecureBootMismatch_OpenSavePidlMRU";

var suspicious = false;
var reasons = [];
var warnings = [];
var evidence = [];

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

function addEvidence(k, v) {
    try {
        evidence.push(k + "=" + String(v));
        log("[UEFI][DATA] " + k + " = " + String(v));
    } catch (e) {}
}

function addReason(r) {
    suspicious = true;
    reasons.push(r);
    log("[UEFI][DETECTION] " + r);
}

function addWarning(w) {
    warnings.push(w);
    log("[UEFI][WARN] " + w);
}

function norm(s) {
    if (s === null || s === undefined) return "";
    return String(s).replace(/^\s+|\s+$/g, "");
}

function lower(s) {
    return norm(s).toLowerCase();
}

function parseBoolLoose(v) {
    var x = lower(v);

    if (x === "true" || x === "1" || x === "yes" || x === "on") return true;
    if (x === "false" || x === "0" || x === "no" || x === "off") return false;

    return null;
}

function parseIntLoose(v) {
    var x = norm(v);
    if (x.length === 0) return null;

    var n = parseInt(x, 10);
    if (isNaN(n)) return null;
    return n;
}

function parseKV(lines) {
    var out = {};

    for (var i = 0; i < lines.length; i++) {
        var line = norm(lines[i]);

        // Expected format:
        // ECHO_KV|Key|Value
        if (line.indexOf("ECHO_KV|") !== 0) {
            continue;
        }

        var parts = line.split("|");
        if (parts.length < 3) continue;

        var key = norm(parts[1]);
        var value = parts.slice(2).join("|");

        out[key] = value;
    }

    return out;
}

function logLines(prefix, lines, maxLines) {
    if (!lines) return;

    var limit = maxLines || 250;

    for (var i = 0; i < lines.length && i < limit; i++) {
        log(prefix + " " + String(lines[i]));
    }

    if (lines.length > limit) {
        log(prefix + " ... truncated " + String(lines.length - limit) + " additional lines");
    }
}

function containsAnyNeedle(text, needles) {
    var hits = [];

    for (var i = 0; i < needles.length; i++) {
        if (text.indexOf(needles[i]) !== -1) {
            hits.push(needles[i]);
        }
    }

    return hits;
}

// -----------------------------------------------------------------------------
// SecureBoot / UEFI collector
// -----------------------------------------------------------------------------

var psSecureBootCollector = `
$ErrorActionPreference = "Continue"

function Out-KV {
    param(
        [string]$Key,
        [object]$Value
    )

    if ($null -eq $Value) {
        Write-Output ("ECHO_KV|" + $Key + "|")
    } else {
        $s = [string]$Value
        $s = $s.Replace([string][char]13, " ")
        $s = $s.Replace([string][char]10, " ")
        $s = $s.Replace("|", "Â¦")

        if ($s.Length -gt 1200) {
            $s = $s.Substring(0, 1200)
        }

        Write-Output ("ECHO_KV|" + $Key + "|" + $s)
    }
}

Out-KV "CollectorStartedUtc" ([DateTime]::UtcNow.ToString("o"))
Out-KV "ComputerName" $env:COMPUTERNAME
Out-KV "UserName" $env:USERNAME
Out-KV "Is64BitOS" ([Environment]::Is64BitOperatingSystem)

try {
    $os = Get-CimInstance Win32_OperatingSystem
    Out-KV "OSCaption" $os.Caption
    Out-KV "OSVersion" $os.Version
    Out-KV "OSBuildNumber" $os.BuildNumber
    Out-KV "LastBootUpTime" $os.LastBootUpTime
} catch {
    Out-KV "OSInfoError" $_.Exception.Message
}

try {
    $cs = Get-CimInstance Win32_ComputerSystem
    Out-KV "Manufacturer" $cs.Manufacturer
    Out-KV "Model" $cs.Model
    Out-KV "SystemType" $cs.SystemType
    Out-KV "HypervisorPresent" $cs.HypervisorPresent
} catch {
    Out-KV "ComputerSystemError" $_.Exception.Message
}

try {
    $fw = Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control" -Name "PEFirmwareType" -ErrorAction SilentlyContinue
    Out-KV "PEFirmwareType" $fw.PEFirmwareType
} catch {
    Out-KV "PEFirmwareTypeError" $_.Exception.Message
}

$regPath = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State"

try {
    $sb = Get-ItemProperty -Path $regPath -ErrorAction Stop

    Out-KV "RegPathExists" "true"
    Out-KV "RegUEFISecureBootEnabled" $sb.UEFISecureBootEnabled
    Out-KV "RegPolicyPublisher" $sb.PolicyPublisher
    Out-KV "RegSecureBootPolicy" $sb.SecureBootPolicy
    Out-KV "RegSetupMode" $sb.SetupMode
    Out-KV "RegAuditMode" $sb.AuditMode
} catch {
    Out-KV "RegPathExists" "false"
    Out-KV "RegSecureBootStateError" $_.Exception.Message
}

try {
    $policy = Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Policy" -ErrorAction SilentlyContinue

    if ($null -ne $policy) {
        Out-KV "RegPolicyPathExists" "true"

        foreach ($p in $policy.PSObject.Properties) {
            if ($p.Name -notmatch "^PS") {
                Out-KV ("RegPolicy_" + $p.Name) $p.Value
            }
        }
    } else {
        Out-KV "RegPolicyPathExists" "false"
    }
} catch {
    Out-KV "RegPolicyError" $_.Exception.Message
}

try {
    $confirm = Confirm-SecureBootUEFI
    Out-KV "ConfirmSecureBootUEFI_Result" $confirm
    Out-KV "ConfirmSecureBootUEFI_Error" ""
} catch {
    Out-KV "ConfirmSecureBootUEFI_Result" "ERROR"
    Out-KV "ConfirmSecureBootUEFI_Error" $_.Exception.Message
}

$uefiVars = @(
    "SecureBoot",
    "SetupMode",
    "AuditMode",
    "DeployedMode",
    "PK",
    "KEK",
    "db",
    "dbx"
)

foreach ($name in $uefiVars) {
    try {
        $v = Get-SecureBootUEFI -Name $name -ErrorAction Stop

        Out-KV ("UEFIVar_" + $name + "_Exists") "true"

        if ($null -ne $v.Bytes) {
            Out-KV ("UEFIVar_" + $name + "_ByteLength") $v.Bytes.Length

            $take = [Math]::Min(16, $v.Bytes.Length)
            $first = ""

            if ($take -gt 0) {
                $first = (($v.Bytes | Select-Object -First $take) | ForEach-Object { $_.ToString("X2") }) -join ""
            }

            Out-KV ("UEFIVar_" + $name + "_First16Hex") $first
        }

        if ($null -ne $v.Attributes) {
            Out-KV ("UEFIVar_" + $name + "_Attributes") $v.Attributes
        }
    } catch {
        Out-KV ("UEFIVar_" + $name + "_Exists") "false"
        Out-KV ("UEFIVar_" + $name + "_Error") $_.Exception.Message
    }
}

$logsToCollect = @(
    "Microsoft-Windows-Kernel-Boot/Operational",
    "Microsoft-Windows-Kernel-Boot/Admin",
    "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-TPM-WMI/Operational"
)

foreach ($logName in $logsToCollect) {
    try {
        $evs = Get-WinEvent -LogName $logName -MaxEvents 25 -ErrorAction Stop

        foreach ($ev in $evs) {
            $msg = ""

            try {
                $msg = $ev.Message
            } catch {
                $msg = ""
            }

            if ($null -eq $msg) {
                $msg = ""
            }

            $msg = $msg.Replace([string][char]13, " ")
            $msg = $msg.Replace([string][char]10, " ")
            $msg = $msg.Replace("|", "Â¦")

            if ($msg.Length -gt 250) {
                $msg = $msg.Substring(0, 250)
            }

            Out-KV ("Event_" + $logName + "_" + $ev.Id + "_" + $ev.RecordId) ($ev.TimeCreated.ToString("o") + " | " + $msg)
        }
    } catch {
        Out-KV ("EventLog_" + $logName + "_Error") $_.Exception.Message
    }
}

Out-KV "CollectorFinishedUtc" ([DateTime]::UtcNow.ToString("o"))
`;

var psLines = [];

try {
    psLines = performPS(psSecureBootCollector);
} catch (e) {
    addWarning("performPS SecureBoot collector failed: " + e);
    psLines = [];
}

logLines("[UEFI][RAW-PS]", psLines, 350);

var data = parseKV(psLines);