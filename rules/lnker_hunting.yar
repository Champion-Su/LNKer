rule LNKer_LNK_Downloader_Command : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Downloader_Command"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "Broad retrieval-tool, transfer-action and remote-address co-occurrence."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g0_2 = "curl.exe" ascii wide nocase
        $g0_3 = "certutil.exe" ascii wide nocase
        $g0_4 = "bitsadmin.exe" ascii wide nocase
        $g1_0 = "Invoke-WebRequest" ascii wide nocase
        $g1_1 = "DownloadString" ascii wide nocase
        $g1_2 = "DownloadFile" ascii wide nocase
        $g1_3 = "-urlcache" ascii wide nocase
        $g1_4 = "/transfer" ascii wide nocase
        $g1_5 = "--output" ascii wide nocase
        $g2_0 = "https://" ascii wide nocase
        $g2_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Remote_Proxy_Execution : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Remote_Proxy_Execution"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Remote resource referenced with a proxy or script host; no download claim."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "mshta.exe" ascii wide nocase
        $g0_1 = "regsvr32.exe" ascii wide nocase
        $g0_2 = "rundll32.exe" ascii wide nocase
        $g0_3 = "wscript.exe" ascii wide nocase
        $g0_4 = "cscript.exe" ascii wide nocase
        $g1_0 = "https://" ascii wide nocase
        $g1_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*)
}

rule LNKer_LNK_Staging_Command : lnker lnk hunting staging
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Staging_Command"
        quality_status = "candidate_only"
        category = "staging"
        rationale = "Interpreter context contains decoding and writing markers."
        attack_candidates = "T1140"
        references = "https://attack.mitre.org/techniques/T1140/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "cmd.exe" ascii wide nocase
        $g0_1 = "powershell.exe" ascii wide nocase
        $g0_2 = "pwsh.exe" ascii wide nocase
        $g1_0 = "FromBase64String" ascii wide nocase
        $g1_1 = "-decode " ascii wide nocase
        $g2_0 = "WriteAllBytes" ascii wide nocase
        $g2_1 = "Set-Content" ascii wide nocase
        $g2_2 = "Out-File" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Recycle_Bin_Proxy : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Recycle_Bin_Proxy"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Proxy references executable-like content in a recycle-bin-like path."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "rundll32.exe" ascii wide nocase
        $g0_1 = "cmd.exe" ascii wide nocase
        $g1_0 = "RECYCLER\\" ascii wide nocase
        $g1_1 = "RECYCLER.BIN\\" ascii wide nocase
        $g1_2 = "$Recycle.Bin\\" ascii wide nocase
        $g2_0 = ".dll," ascii wide nocase
        $g2_1 = ".exe" ascii wide nocase
        $g2_2 = ".com" ascii wide nocase
        $g2_3 = ".cpl" ascii wide nocase
        $raw_arg_guard = /(RECYCLER(\.BIN)?|\$Recycle\.Bin)\\[^\r\n\x00]{1,260}\.(exe|com|cpl|dll)/ ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        $raw_arg_guard
}

rule LNKer_LNK_PowerShell_WebRequest_Save : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_WebRequest_Save"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "PowerShell web request includes an output-file argument."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "Invoke-WebRequest" ascii wide nocase
        $g1_1 = "Invoke-RestMethod" ascii wide nocase
        $g2_0 = "-OutFile" ascii wide nocase
        $g3_0 = "https://" ascii wide nocase
        $g3_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_PowerShell_WebClient_Save : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_WebClient_Save"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "WebClient and DownloadFile markers occur with a remote address."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "Net.WebClient" ascii wide nocase
        $g2_0 = "DownloadFile" ascii wide nocase
        $g3_0 = "https://" ascii wide nocase
        $g3_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_PowerShell_Remote_Expression : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_Remote_Expression"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "Remote string retrieval and expression-evaluation markers co-occur."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "DownloadString" ascii wide nocase
        $g2_0 = "Invoke-Expression" ascii wide nocase
        $g2_1 = "iex " ascii wide nocase
        $g3_0 = "https://" ascii wide nocase
        $g3_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_Certutil_URLCache : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Certutil_URLCache"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "Certutil URL-cache transfer request with a remote address."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "certutil.exe" ascii wide nocase
        $g1_0 = "-urlcache" ascii wide nocase
        $g2_0 = "https://" ascii wide nocase
        $g2_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_BITS_Transfer : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_BITS_Transfer"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "BITS transfer command references a remote resource."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "bitsadmin.exe" ascii wide nocase
        $g1_0 = "/transfer" ascii wide nocase
        $g2_0 = "https://" ascii wide nocase
        $g2_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Curl_Save : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Curl_Save"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "Curl remote request contains an explicit output option."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "curl.exe" ascii wide nocase
        $g1_0 = "--output" ascii wide nocase
        $g1_1 = "-o " ascii wide nocase
        $g2_0 = "https://" ascii wide nocase
        $g2_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Wget_Save : lnker lnk hunting retrieval
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Wget_Save"
        quality_status = "candidate_only"
        category = "retrieval"
        rationale = "Wget remote request contains an output-document option."
        attack_candidates = "T1105"
        references = "https://attack.mitre.org/techniques/T1105/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "wget.exe" ascii wide nocase
        $g1_0 = "--output-document" ascii wide nocase
        $g1_1 = "-O " ascii wide nocase
        $g2_0 = "https://" ascii wide nocase
        $g2_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Msiexec_Remote_Install : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Msiexec_Remote_Install"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Windows Installer request references a remote package."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "msiexec.exe" ascii wide nocase
        $g1_0 = "/i " ascii wide nocase
        $g1_1 = "/package " ascii wide nocase
        $g2_0 = "https://" ascii wide nocase
        $g2_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Mshta_Remote_HTA : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Mshta_Remote_HTA"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "MSHTA target references an HTA-like remote resource."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "mshta.exe" ascii wide nocase
        $g1_0 = "https://" ascii wide nocase
        $g1_1 = "http://" ascii wide nocase
        $g2_0 = ".hta" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Regsvr32_Remote_Scriptlet : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Regsvr32_Remote_Scriptlet"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Regsvr32 scriptlet markers and a remote installation parameter co-occur."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "regsvr32.exe" ascii wide nocase
        $g1_0 = "scrobj.dll" ascii wide nocase
        $g2_0 = "/i:" ascii wide nocase
        $g3_0 = "https://" ascii wide nocase
        $g3_1 = "http://" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_Rundll32_Script_Protocol : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Rundll32_Script_Protocol"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Rundll32 script-protocol and HTML-application entrypoint markers."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "rundll32.exe" ascii wide nocase
        $g1_0 = "javascript:" ascii wide nocase
        $g1_1 = "vbscript:" ascii wide nocase
        $g2_0 = "RunHTMLApplication" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Rundll32_DLL_Entry : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Rundll32_DLL_Entry"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Rundll32 references a DLL export; legitimate administration can match."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "rundll32.exe" ascii wide nocase
        $g1_0 = ".dll," ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*)
}

rule LNKer_LNK_Rundll32_ControlPanel : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Rundll32_ControlPanel"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Control-panel proxy handoff references a CPL artifact."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "rundll32.exe" ascii wide nocase
        $g1_0 = "Control_RunDLL" ascii wide nocase
        $g2_0 = ".cpl" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_MSBuild_Project : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_MSBuild_Project"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "MSBuild project invocation; project contents and intent are unverified."
        attack_candidates = "T1127.001"
        references = "https://attack.mitre.org/techniques/T1127/001/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "msbuild.exe" ascii wide nocase
        $g1_0 = ".csproj" ascii wide nocase
        $g1_1 = ".vbproj" ascii wide nocase
        $g1_2 = ".proj" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*)
}

rule LNKer_LNK_InstallUtil_Assembly : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_InstallUtil_Assembly"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "InstallUtil assembly registration/unregistration context."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "installutil.exe" ascii wide nocase
        $g1_0 = "/U " ascii wide nocase
        $g1_1 = "/uninstall " ascii wide nocase
        $g2_0 = ".dll" ascii wide nocase
        $g2_1 = ".exe" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Regasm_Assembly : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Regasm_Assembly"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Regasm registration context references a managed assembly."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "regasm.exe" ascii wide nocase
        $g1_0 = ".dll" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*)
}

rule LNKer_LNK_Regsvcs_Assembly : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Regsvcs_Assembly"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Regsvcs registration context references a managed assembly."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "regsvcs.exe" ascii wide nocase
        $g1_0 = ".dll" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*)
}

rule LNKer_LNK_WMIC_Process_Create : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_WMIC_Process_Create"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "WMIC process-create request names a command interpreter."
        attack_candidates = "T1047"
        references = "https://attack.mitre.org/techniques/T1047/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "wmic.exe" ascii wide nocase
        $g1_0 = "process call create" ascii wide nocase
        $g2_0 = "cmd.exe" ascii wide nocase
        $g2_1 = "powershell.exe" ascii wide nocase
        $g2_2 = "pwsh.exe" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Forfiles_Command : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Forfiles_Command"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Forfiles command option references a command interpreter."
        attack_candidates = "T1059"
        references = "https://attack.mitre.org/techniques/T1059/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "forfiles.exe" ascii wide nocase
        $g1_0 = "/c " ascii wide nocase
        $g2_0 = "cmd.exe" ascii wide nocase
        $g2_1 = "powershell.exe" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Pcalua_Application : lnker lnk hunting handoff
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Pcalua_Application"
        quality_status = "candidate_only"
        category = "handoff"
        rationale = "Compatibility assistant application handoff marker."
        attack_candidates = "T1218"
        references = "https://attack.mitre.org/techniques/T1218/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "pcalua.exe" ascii wide nocase
        $g1_0 = "-a " ascii wide nocase
        $g2_0 = ".exe" ascii wide nocase
        $raw_arg_guard = /-a[ \t]+"?[^"\r\n\x00]{1,260}\.exe("|[ \t\x00]|$)/ ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        $raw_arg_guard
}

rule LNKer_LNK_Certutil_Decode : lnker lnk hunting staging
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Certutil_Decode"
        quality_status = "candidate_only"
        category = "staging"
        rationale = "Certutil decoding marker; subsequent payload execution is not established."
        attack_candidates = "T1140"
        references = "https://attack.mitre.org/techniques/T1140/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "certutil.exe" ascii wide nocase
        $g1_0 = "-decode " ascii wide nocase
        $g1_1 = "-decodehex " ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*)
}

rule LNKer_LNK_PowerShell_Base64_Write : lnker lnk hunting staging
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_Base64_Write"
        quality_status = "candidate_only"
        category = "staging"
        rationale = "Base64 conversion and byte-writing markers in PowerShell context."
        attack_candidates = "T1140"
        references = "https://attack.mitre.org/techniques/T1140/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "FromBase64String" ascii wide nocase
        $g2_0 = "WriteAllBytes" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Archive_Extract_Script : lnker lnk hunting staging
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Archive_Extract_Script"
        quality_status = "candidate_only"
        category = "staging"
        rationale = "Archive extraction and script-host references co-occur in a command body."
        attack_candidates = "T1140"
        references = "https://attack.mitre.org/techniques/T1140/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "cmd.exe" ascii wide nocase
        $g0_1 = "powershell.exe" ascii wide nocase
        $g1_0 = "tar.exe" ascii wide nocase
        $g1_1 = "Expand-Archive" ascii wide nocase
        $g2_0 = "-xf " ascii wide nocase
        $g2_1 = "-DestinationPath" ascii wide nocase
        $g3_0 = ".ps1" ascii wide nocase
        $g3_1 = ".vbs" ascii wide nocase
        $g3_2 = ".js" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_Self_Read_Extraction : lnker lnk hunting staging
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Self_Read_Extraction"
        quality_status = "candidate_only"
        category = "staging"
        rationale = "A text-extraction utility references a shortcut and temporary output."
        attack_candidates = "T1140"
        references = "https://attack.mitre.org/techniques/T1140/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "cmd.exe" ascii wide nocase
        $g1_0 = "findstr" ascii wide nocase
        $g2_0 = ".lnk" ascii wide nocase
        $g3_0 = "%TEMP%" ascii wide nocase
        $g3_1 = "%TMP%" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_PowerShell_Decompression : lnker lnk hunting staging
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_Decompression"
        quality_status = "candidate_only"
        category = "staging"
        rationale = "Encoded-data and decompression API markers in PowerShell context."
        attack_candidates = "T1140"
        references = "https://attack.mitre.org/techniques/T1140/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "FromBase64String" ascii wide nocase
        $g2_0 = "GZipStream" ascii wide nocase
        $g2_1 = "DeflateStream" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_PowerShell_Assembly_Load : lnker lnk hunting staging
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_Assembly_Load"
        quality_status = "candidate_only"
        category = "staging"
        rationale = "Decoded-data and managed assembly-loading markers co-occur."
        attack_candidates = "T1140"
        references = "https://attack.mitre.org/techniques/T1140/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "FromBase64String" ascii wide nocase
        $g2_0 = "Reflection.Assembly" ascii wide nocase
        $g3_0 = "Load(" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_Scheduled_Task_Create : lnker lnk hunting persistence
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Scheduled_Task_Create"
        quality_status = "candidate_only"
        category = "persistence"
        rationale = "Scheduled-task creation request contains a task-action parameter."
        attack_candidates = "T1053.005"
        references = "https://attack.mitre.org/techniques/T1053/005/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "schtasks.exe" ascii wide nocase
        $g1_0 = "/create" ascii wide nocase
        $g2_0 = "/tr " ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Registry_RunKey_Modification : lnker lnk hunting persistence
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Registry_RunKey_Modification"
        quality_status = "candidate_only"
        category = "persistence"
        rationale = "Registry write request references a Run/RunOnce key."
        attack_candidates = "T1547.001"
        references = "https://attack.mitre.org/techniques/T1547/001/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "reg.exe" ascii wide nocase
        $g1_0 = "add " ascii wide nocase
        $g2_0 = "CurrentVersion\\Run" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_WMI_Event_Subscription : lnker lnk hunting persistence
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_WMI_Event_Subscription"
        quality_status = "candidate_only"
        category = "persistence"
        rationale = "WMI instance-creation and subscription-class markers co-occur."
        attack_candidates = "T1546.003"
        references = "https://attack.mitre.org/techniques/T1546/003/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "Set-WmiInstance" ascii wide nocase
        $g1_1 = "New-CimInstance" ascii wide nocase
        $g2_0 = "__EventFilter" ascii wide nocase
        $g2_1 = "__FilterToConsumerBinding" ascii wide nocase
        $g3_0 = "root\\subscription" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*) and
        1 of ($g3_*)
}

rule LNKer_LNK_PowerShell_Encoded_Hidden : lnker lnk hunting evasion
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_Encoded_Hidden"
        quality_status = "candidate_only"
        category = "evasion"
        rationale = "Encoded-command and hidden-window options co-occur."
        attack_candidates = "T1027,T1564.003"
        references = "https://attack.mitre.org/techniques/T1027/ ; https://attack.mitre.org/techniques/T1564/003/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "-EncodedCommand " ascii wide nocase
        $g1_1 = "-enc " ascii wide nocase
        $g2_0 = "-WindowStyle Hidden" ascii wide nocase
        $g2_1 = "-w hidden" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_PowerShell_Policy_Hidden : lnker lnk hunting evasion
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_PowerShell_Policy_Hidden"
        quality_status = "candidate_only"
        category = "evasion"
        rationale = "Execution-policy override and hidden-window request co-occur."
        attack_candidates = "T1564.003"
        references = "https://attack.mitre.org/techniques/T1564/003/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g1_0 = "-ExecutionPolicy Bypass" ascii wide nocase
        $g1_1 = "-ep bypass" ascii wide nocase
        $g2_0 = "-WindowStyle Hidden" ascii wide nocase
        $g2_1 = "-w hidden" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}

rule LNKer_LNK_Document_Icon_Script_Host : lnker lnk hunting deception
{
    meta:
        catalog_version = "2026.09.22"
        catalog_rule_id = "LNKer_LNK_Document_Icon_Script_Host"
        quality_status = "candidate_only"
        category = "deception"
        rationale = "Document-associated icon path accompanies a script-host target."
        attack_candidates = "T1036"
        references = "https://attack.mitre.org/techniques/T1036/"
        evidence_scope = "whole_file_literal_cooccurrence"
        boundary = "Review lead only; not a malice verdict or proof of execution"
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $g0_0 = "powershell.exe" ascii wide nocase
        $g0_1 = "pwsh.exe" ascii wide nocase
        $g0_2 = "wscript.exe" ascii wide nocase
        $g0_3 = "cscript.exe" ascii wide nocase
        $g0_4 = "mshta.exe" ascii wide nocase
        $g1_0 = "winword.exe" ascii wide nocase
        $g1_1 = "acrord32.exe" ascii wide nocase
        $g1_2 = "acrobat.exe" ascii wide nocase
        $g2_0 = ".ps1" ascii wide nocase
        $g2_1 = ".vbs" ascii wide nocase
        $g2_2 = ".js" ascii wide nocase
        $g2_3 = ".hta" ascii wide nocase
    condition:
        filesize >= 76 and
        filesize <= 268435456 and
        $lnk_header at 0 and
        1 of ($g0_*) and
        1 of ($g1_*) and
        1 of ($g2_*)
}
