# LNKer

LNKer is a static analysis tool for Windows Shell Link files. It provides structural parsing, anomaly recovery, Deception / Evasion / Execution feature extraction, attack-chain role classification, offline knowledge matching, sample grouping, and candidate YARA rule generation.

The command line is the primary interface; the current implementation is also available as a Python library. Version **2.1.1** requires Python 3.10 or later. Core analysis has no third-party runtime dependencies.

## Quick start

Run these commands from the project directory:

~~~powershell
python main.py doctor
python main.py analyze -f "C:\samples\example.lnk"
python main.py analyze -d "C:\samples" --workers 4 -j "C:\results\analyses.jsonl" --summary "C:\results\summary.json"
~~~

Install the command-line entry point:

~~~powershell
python -m pip install -e .
lnker --help
lnker analyze -f "C:\samples\example.lnk"
~~~

Optional static scanning engines:

~~~powershell
python -m pip install -e ".[yara]"
python -m pip install -e ".[yarax]"
~~~

Use .[all] to install both engines. Parsing, classification, knowledge matching, and grouping work without them. If scanning is requested and a backend is unavailable, LNKer reports that condition separately from a successful scan with zero matches. The doctor command checks installation status; it does not replace rule compilation and scan validation.

## Analysis workflow

~~~text
LNK bytes -> bounded structural parsing -> command and field normalization
                                           |-> static behavior and roles
                                           |-> three-dimensional taxonomy observations
                                           |-> local knowledge and rule matching
                                           +-> JSON / JSONL / CSV / terminal reports

Analysis results -> template or structural groups -> candidate rules
                 -> independent held-out data and real-engine validation

VT JSON -> report-field projection -> the same role rules with report-scoped evidence
~~~

### Structural parsing and recovery

- Validate HeaderSize and the Shell Link CLSID, using the specified little-endian representation.
- Parse ShellLinkHeader, LinkTargetIDList, LinkInfo, StringData, and ExtraData.
- Extract target paths, arguments, relative paths, working directories, descriptions, icon paths, and timestamps.
- Parse environment target blocks, Tracker, Vista IDList, PropertyStore, common ShellItem types, and BEEF extensions within defined bounds.
- Record invalid lengths, offsets, truncation, and missing terminal blocks. Sliding recovery retains skipped-region offsets, lengths, hashes, and previews.
- Preserve raw evidence for unknown structures; skipping a structure does not establish complete semantic decoding.
- Report data after TerminalBlock, historical target differences, and inconsistencies between flags and blocks.
- Handle UTF-16LE and candidate ANSI encodings separately, preserving raw bytes, candidate encodings, ambiguity, and decode errors.

The default per-file limit is 256 MiB and the recovery search window is 1 MiB. Adjust them with --max-file-size and --recovery-scan. Setting --recovery-scan 0 disables sliding searches while retaining bounds checks and truncation protection.

### Taxonomy features and command context

The taxonomy output organizes field evidence into Deception, Evasion, and Execution observations:

- Double extensions, description/target and icon/target presentation hints, bidirectional text controls, and invisible characters.
- Long arguments, whitespace padding, deep relative paths, and window-display requests.
- Encoding ambiguity, length or boundary anomalies, ShellItem anomalies, and post-terminal data.
- Character, token, and encoding obfuscation indicators, including bounded Base64 decoding.
- Candidate handoffs to executables, interpreters, native proxies, Office documents, scripts, remote resources, and project files.
- Explicit command-action context for registry operations, scheduled tasks, WMI, and system inspection.
- Remote, companion-file, and embedded-data origin indicators kept separate from role labels.

Normalization previews can use a caller-supplied environment-variable mapping. Expansion is bounded, records unresolved variables, and detects cycles. The analyzer does not use its host environment as the sample's runtime environment or execute scripts and substitution expressions. PowerShell aliases are reported as candidates because a sample's environment can redefine them.

These observations do not directly increase the existing detection score. A native program name or standard Windows path does not verify a signature; an Office-document handoff does not establish the presence of macros; an executable extension does not prove PE format or maliciousness.

The implementation and evidence boundaries are in [taxonomy.py](lnker/taxonomy.py).

### Attack-chain roles

A sample can receive multiple roles. Primary-role priority is downloader > stager > linker > launcher; insufficient evidence produces unknown.

| Role | Minimum evidence | Insufficient by itself |
| --- | --- | --- |
| Downloader | Explicit remote retrieval action and a remote address | A URL string |
| Stager | Decode, extract, or write action with supporting multi-step context | Base64 text or an overlay |
| Linker | An interpreter or proxy hands control to a companion artifact, script, or remote resource | A local program name |
| Launcher | An executable target or command without a more specific supported role | Not a maliciousness verdict |
| Unknown | Recovered fields lack a role-specific action | Not a benign verdict |

Output includes evidence, role_assessments, confidence, and limitations. The attack_chain.stages field represents static command references, not a complete shell AST or an observed execution trace.

The detection result is a heuristic assessment of the shortcut's static content. The intrinsic_assessment and dependency_context fields remain separate. Companion-payload or VirusTotal labels do not change the intrinsic assessment. Role rules are implemented in [semantics.py](lnker/semantics.py).

## Command-line usage

### Files and directories

Store parsing reports in `output/parsed_results/`. For example:

~~~powershell
python main.py analyze -d "C:\samples" -j output/parsed_results/analyses.json -c output/parsed_results/analyses.csv
~~~

CLI analysis reports omit the local sample path. JSON uses `source.id` (the
content SHA-256 when available) and an English `source.name`; non-ASCII names
fall back to the identifier. `source.path_id` is a hash of the original path,
not a content hash, and distinguishes copies when naming per-file reports.
CSV uses `source_id` instead of `source_path`, and batch manifests use sample
identifiers. The Python parser API retains the original path for internal use.
Embedded LNK targets, commands and other evidence are unchanged. This is sample
location hiding, not general anonymization of all evidence or configuration.
Explicit output destinations still take precedence; without output options,
analysis remains console-only.

~~~powershell
python main.py analyze -f "C:\samples\example.lnk" --format json
python main.py analyze -d "C:\samples" --no-recursive -j "C:\results\analyses.json" -c "C:\results\analyses.csv"
python main.py analyze -d "C:\samples" -j "C:\results\per-file" --summary "C:\results\counts.json"
python main.py analyze -f "C:\samples\example.lnk" --rules rules\lnker_hunting.yar --yarax-rules rules\lnker_hunting.yarax
~~~

Legacy -f / -d invocations without a subcommand remain supported. The -p option prints full JSON to standard output for compatibility. Text reports accept --color auto|always|never and sanitize untrusted terminal control characters. CSV output protects sample-derived fields from formula interpretation.

| Output option | Content |
| --- | --- |
| -j result.json | Combined configuration, summary, results, and errors |
| -j result.jsonl | One complete analysis per line; add --summary for error accounting and statistics |
| -j directory | One JSON file per input, plus a _batch.json manifest |
| -c result.csv | Targets, roles, evidence IDs, taxonomy, knowledge matches, and scan results |
| --summary counts.json | File counts, deduplicated sample counts, primary and overlapping roles, features, and configuration |

Role counts use recognized LNK files as the denominator. Duplicate SHA-256 values do not increase unique-sample counts. Hashes with conflicting role evidence are listed separately and excluded from the unique-role denominator. Multi-label counts overlap and cannot be summed into a sample total. Read failures, non-LNK files, and unknown roles are recorded separately.

Keep output outside the input directory where practical. Output must not overwrite an input, rule, or knowledge file. Grouping and candidate-rule output directories must be new or empty.

The --workers option controls concurrent parsing with a bounded task queue and deterministic output order. Raw-LNK batch analysis still collects results in memory. JSONL is an output format, not an unlimited streaming guarantee. Process large corpora in batches and choose concurrency with sample sizes in mind.

### Environment-variable mappings

Prepare a local JSON object:

~~~json
{"SystemRoot":"C:\\Windows","TEMP":"C:\\Sandbox\\Temp"}
~~~

~~~powershell
python main.py analyze -f "C:\samples\example.lnk" --environment "C:\knowledge\environment.json"
~~~

Expansion affects only the taxonomy.normalization inspection preview. It does not change raw fields, role evidence, or the existing risk score.

### External knowledge and rule libraries

~~~powershell
python main.py knowledge list
python main.py knowledge validate --knowledge "C:\knowledge\organization.json"
python main.py analyze -f "C:\samples\example.lnk" --knowledge "C:\knowledge\organization.json"
python main.py knowledge import-attack --source "C:\knowledge\enterprise-attack.json" --output "C:\knowledge\attack-metadata.json"
python main.py analyze -d "C:\samples" --knowledge "C:\knowledge\attack-metadata.json" --knowledge "C:\knowledge\organization.json"
~~~

The bundled context pack includes ATT&CK technique metadata, executable references, and observational rules with MITRE, Microsoft, and original threat-report citations. Inspect the current inventory with knowledge list. It is a curated starting point rather than a complete ATT&CK or LOLBAS mirror.

Knowledge packs use JSON. Rules accept bounded field paths, all / any groups, and equals / contains / exists comparisons. The evaluator does not load Python plugins, execute arbitrary expressions, or accept arbitrary regular expressions. Pack, rule, executable-ID, and alias conflicts are reported. Later explicit packs can replace ATT&CK technique metadata; every overlap records the previous pack and selected pack. The --no-builtin-knowledge option disables the bundled pack.

A minimal local review pack has the following structure:

~~~json
{
  "schema_version": 1,
  "id": "organization-review",
  "version": "1.0.0",
  "name": "Organization shortcut review",
  "sources": [
    {"name": "Local policy", "url": "https://example.invalid/security/shortcut-policy"}
  ],
  "rules": [
    {
      "id": "ORG_LINKER_REVIEW",
      "name": "Linker review",
      "description": "Review shortcuts with a statically supported linker role.",
      "references": ["https://example.invalid/security/shortcut-policy"],
      "when": {
        "any": [
          {"field": "attack_chain.primary_role", "op": "equals", "value": "linker"},
          {"field": "attack_chain.secondary_roles", "op": "equals", "value": "linker"}
        ]
      }
    }
  ]
}
~~~

Replace the example policy URL with the actual source. Technique references in custom rules must resolve to metadata in one of the loaded packs. Field paths can inspect canonical, header, parse, anomalies, overlay, source.name, selected attack_chain role/evidence fields, and taxonomy.features. A wildcard traverses a list, for example taxonomy.features.*.rule_id. Missing fields do not match; a missing observation in a partial parse is not a benign verdict.

STIX import converts active technique metadata from a local file. It does not generate detection rules or access the network. Results retain pack versions, SHA-256 values, sources, and match evidence. Hashes support reproducibility rather than source authentication. Review external content before placing it under version control.

Knowledge findings do not change the intrinsic verdict or role assignments. Executable-name matches are contextual references, and ATT&CK matches are technique candidates rather than confirmed behavior. VT rows store pack_ids; the VT batch summary retains full knowledge-pack provenance.

See the [bundled context pack](lnker/data/knowledge.json), [knowledge evaluator](lnker/knowledge.py), and [rule catalog](rules/README.md). Classic YARA and YARA-X remain separate integrations through --rules and --yarax-rules.

### Grouping and candidate rules

~~~powershell
python main.py cluster --analysis "C:\results\analyses.jsonl" --method template --output-dir "C:\results\clusters-template"
python main.py cluster --analysis "C:\results\per-file" --method structural --min-cluster-size 3 --output-dir "C:\results\clusters-structural" --generate-rules
python main.py cluster --analysis "C:\results\analyses.json" --benign-sha256 "C:\labels\known-benign.txt" --output-dir "C:\results\clusters-controls"
~~~

The template method groups normalized command templates deterministically. The structural method groups target categories and argument-shape signatures. Output includes fingerprints, stable group IDs, member hashes, duplicate/conflict/unassigned records, and CSV manifests. These methods are not learned similarity models and do not establish a threat actor or shortcut generator.

Supply independently established benign labels as a text file containing one SHA-256 value per line. Groups containing known-benign members cannot directly export detection candidates. Missing benign labels do not establish maliciousness.

Generate and evaluate a candidate independently:

~~~powershell
python main.py yara-generate --analysis "C:\results\training-cluster.json" --rule-id lnk_cluster_review --output-dir "C:\results\candidate-rules"
python main.py yara-evaluate --bundle "C:\results\candidate-rules\lnk_cluster_review.quality.json" --positives "C:\results\held-out.json" --benign "C:\results\benign.json" --out-cluster "C:\results\out-cluster.json" --output "C:\results\quality.json"
~~~

Outputs include portable YARA, structured YARA-X, and quality metadata. Generation, compilation, feature-profile matching, and real-engine validation are separate states. Single-sample generation is rejected by default; --allow-singleton produces an explicitly unvalidated sample-specific candidate.

Deployment requires independent positive and benign samples, separation by template, real-engine scans, and evidence bound to the rule and corpus hashes. The yara-evaluate command does not scan raw files or manufacture real-engine evidence from analysis JSON. Default quality gates require at least 20 independent positive samples, 1,000 benign samples, TPR >= 0.8, and benign FPR <= 0.001. See [clustering.py](lnker/clustering.py) and [yara_generator.py](lnker/yara_generator.py) for the implemented grouping and quality criteria.

### Offline VirusTotal reports

~~~powershell
python main.py vt-reports --dir "E:\reports" --output-dir "E:\results\vt-roles" --workers 8
python main.py vt-reports --dir "E:\reports" --output-dir "E:\results\vt-context" --knowledge "C:\knowledge\organization.json"
~~~

This command reads lnk_info from VT v3 reports, applies the static role rules, and adds report-derived taxonomy and knowledge context. Every JSON file enters the classification ledger. Outputs include report counts, SHA-256-deduplicated counts preferring the latest report, conflict lists, field coverage, and role membership lists. Existing audit output directories are not overwritten.

VT labels and sandbox family names do not assign roles. A report is not an independent parse of the original LNK. Output retains the virustotal_report_lnk_info_only evidence scope, and the intrinsic risk score remains unassessed. Report-snapshot counts cannot automatically be treated as statistics for the paper's 187,752-sample corpus. The projection and counting logic is in [vt_reports.py](lnker/vt_reports.py).

### Interactive entry point

~~~powershell
python main.py interactive
~~~

The menu offers single-file analysis, directory analysis, the knowledge catalog, and environment checks. It calls the same implementation as the regular command line.

## Python API

~~~python
from lnker import LNKParser, analyze_file
from lnker.knowledge import load_knowledge
from lnker.corpus import summarize_analyses

knowledge = load_knowledge([r"C:\knowledge\organization.json"])
result = analyze_file(
    r"C:\samples\example.lnk",
    knowledge=knowledge,
    environment={"SystemRoot": r"C:\Windows"},
    recovery_scan=1024 * 1024,
)
print(result["attack_chain"]["primary_role"])
print(summarize_analyses([result]))

parsed_only = LNKParser().parse_file(r"C:\samples\example.lnk")
~~~

The analyze_file API includes semantic and taxonomy analysis by default. It performs knowledge matching only when a knowledge object is supplied. The CLI loads the bundled pack once and reuses it across the batch. Parser instances hold parse state and should not be shared across threads.

| Field | Meaning |
| --- | --- |
| source / parse / anomalies | File identity, parse state, and structural evidence |
| canonical | Commands, addresses, program references, decoded layers, and field provenance |
| detection | Existing heuristic risk assessment, not a probability |
| attack_chain | Static roles and intrinsic/dependency separation |
| taxonomy | Three-dimensional observations, invocation categories, normalization previews, and context |
| knowledge | Local rule matches, ATT&CK candidates, pack provenance, and limitations |
| yara / yara_x | Optional engine status, matches, and errors |

## Exit codes and operational checks

| Exit code | Meaning |
| --- | --- |
| 0 | Operation completed; not a benign verdict or deployment approval |
| 1 | Operational, input-reading, output-writing, or scanning failure |
| 2 | Invalid arguments, input structure, knowledge pack, or output path |
| 3 | Requested YARA backend unavailable or rule compilation unsuccessful |
| 4 | Rule evaluation did not satisfy the quality gates |

Inspect the current installation and interfaces without analyzing a sample:

~~~powershell
python main.py --version
python main.py doctor
python main.py knowledge validate
python main.py analyze --help
python main.py knowledge import-attack --help
~~~

These are operational checks, not measurements of detection accuracy. A successful parse, command completion, or rule compilation does not establish semantic correctness on a real-world corpus. Archived outputs retain the versions, configurations, paths, and evidence recorded when they were produced.

Run the current rule-library checks from the project root:

~~~powershell
python -m unittest discover -s tests -p "test_*.py" -v
~~~

The rule tests compile and scan inert fixtures when the optional engines are installed. Core cases run in memory; integration cases use temporary files to check scanner paths and includes. They cover positive cases, negative boundaries, and LNK format guards without executing shortcut targets. Engine-dependent tests are skipped if the relevant backend is unavailable; set LNKER_REQUIRE_RULE_ENGINES=1 to require both engines. The [validation record](rules/VALIDATION.md) reports the checked versions and results. Passing these checks does not establish real-corpus detection accuracy.

## Project layout and implementation scope

~~~text
main.py                 Current command-line entry point
lnker/                  Parsing, semantics, taxonomy, knowledge, statistics, grouping, and output
lnker/data/             Versioned bundled knowledge
rules/                  YARA / YARA-X hunting rules and rule catalog
tests/                  Current rule-catalog and optional engine checks
output/                 Generated reports and historical analysis artifacts
legacy/v1/              Historical implementation, excluded from the current entry point
~~~

The current CLI and installable package use main.py and lnker/. The legacy/v1 tree is retained for historical reference and is not part of the current command-line pipeline. It has separate dependencies and behavior. Consult the [legacy notes](legacy/README.md) and [third-party notices](THIRD_PARTY_NOTICES.md) for provenance and source-specific requirements. Preserve those notices when redistributing relevant files.

The current implementation exposes the paper's statically observable feature families, bounded parsing evidence, and role hypotheses. Historical accuracy, performance, and coverage measurements do not automatically carry over to a different checkout, rule set, or corpus.

The current LNKer pipeline does not execute shortcuts, request target URLs, read companion payloads, inject processes, or monitor a sandbox. Unknown ShellItem structures, arbitrary encrypted scripts, actual control flow, icon-pixel meaning, payload maliciousness, and attacker attribution require independent analysis.

### Language and evidence preservation

Project-authored documentation, comments, docstrings, and diagnostics use English. Original sample strings, filenames, filesystem paths, report contents, metadata, author attribution, and license or source notices retain their original text. Translating evidence would alter the object being analyzed; archived outputs are preserved as produced.
