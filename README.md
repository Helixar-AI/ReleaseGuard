# ReleaseGuard

> **The artifact policy engine for `dist/` and `release/` outputs.**

![ReleaseGuard — The Artifact Security Engine](docs/release-guard-banner.png)

ReleaseGuard is an open-source artifact security engine. It scans build outputs for risky content, applies deterministic hardening transforms, generates full SBOMs, signs and attests the final artifacts, and validates them against release policies — locally or in any CI/CD pipeline.

[![CI](https://github.com/Helixar-AI/ReleaseGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Helixar-AI/ReleaseGuard/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/Helixar-AI/ReleaseGuard)](https://goreportcard.com/report/github.com/Helixar-AI/ReleaseGuard)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

---

## Why ReleaseGuard?

Most supply-chain security tools focus on source code, dependencies, containers, or runtime admission. ReleaseGuard focuses on the **final distributable** — the exact artifact that leaves your build system.

That means catching things that slip through everything else:
- Secret keys and API tokens embedded in `dist/` bundles
- Source maps accidentally shipped to production
- Debug symbols inside release binaries
- `.env` files and internal hostnames baked into builds
- Unsigned executables in packaged releases

---

## Quick Start

```bash
# Install (macOS / Linux)
curl -sSfL https://raw.githubusercontent.com/Helixar-AI/ReleaseGuard/main/scripts/install.sh | sh

# Or build from source
git clone https://github.com/Helixar-AI/ReleaseGuard
cd ReleaseGuard && make install

# Bootstrap config
releaseguard init

# Scan your dist folder
releaseguard check ./dist

# Apply safe hardening transforms
releaseguard fix ./dist

# Generate SBOM
releaseguard sbom ./dist

# Full hardening pipeline
releaseguard harden ./dist
```

---

## Core Commands

| Command | Description |
|---|---|
| `releaseguard init` | Bootstrap `.releaseguard.yml` |
| `releaseguard check <path>` | Scan artifact and evaluate policy |
| `releaseguard fix <path>` | Apply safe deterministic transforms |
| `releaseguard sbom <path>` | Generate Software Bill of Materials |
| `releaseguard obfuscate <path>` | Apply obfuscation suite |
| `releaseguard harden <path>` | Full: fix + obfuscate + DRM injection |
| `releaseguard pack <path>` | Package into canonical archive |
| `releaseguard sign <artifact>` | Sign artifact and evidence bundle |
| `releaseguard attest <artifact>` | Emit in-toto / SLSA attestations |
| `releaseguard verify <artifact>` | Verify signatures and policy |
| `releaseguard report <path>` | Export report (JSON, SARIF, HTML) |
| `releaseguard vex <path>` | Enrich SBOM with VEX data |

---

## What's Included (Free & Open Source)

### Scanning
- Secrets detection (API keys, private keys, tokens, `.env` files)
- Metadata leaks (source maps, debug symbols, build paths, internal URLs)
- Unexpected content (test files, `.git` remnants, CI configs)
- License and notice presence checker
- **File size limits** — per-file and total bundle thresholds to catch accidental large binaries or bloated bundles

### SBOM Generation
- **All major ecosystems**: Node.js, Python, Go, Rust, Java, .NET, Ruby, PHP, Container, System packages
- **Default format**: CycloneDX 1.6 JSON, written to `sbom.cdx.json`
- **SPDX option**: `--format spdx` remains accepted, but currently writes ReleaseGuard's internal JSON shape and warns that it is not a conformant SPDX document
- **Legacy format**: `--format releaseguard-json` writes the previous internal JSON shape and remains available for compatibility
- The CycloneDX `sbom.cdx.json` shape changed: it omits the old `format`, `generated_at`, `input_path`, and `total` keys, uses CycloneDX license and hash structures, and merges duplicate purls. Use `--format releaseguard-json` to retain the old keys.
- VEX enrichment via OSV.dev

### Hardening Transforms
- Remove source maps, strip debug info, delete forbidden files
- Normalize archive timestamps for reproducibility
- Add checksums and manifest

### Obfuscation (`light` level — free)
- JS: string encryption, property mangling
- Go: symbol stripping, build path redaction, garble integration
- Python: `.py` source removal, PyArmor integration
- JVM / .NET: symbol renaming, PDB stripping
- Native (ELF / Mach-O / PE): debug section and symbol stripping

### DRM and Anti-Tamper (free)
- Runtime integrity check stub injection (JS, Go, .NET, Python)
- Tamper detection with configurable `exit` or `log` action
- Anti-debug stubs (opt-in)

### Signing and Attestation
- Keyless signing via Sigstore / Fulcio
- Local key signing (GPG, ECDSA)
- in-toto attestation statements
- SLSA Provenance level 2

### Policy Engine
- Built-in YAML rules (severity gates, category gates, license checks)
- Open Policy Agent (Rego) adapter
- Policy bundle loading from local path or OCI registry

### Reporting
- CLI table, JSON, SARIF (GitHub Security tab), Markdown, HTML

---

## What's in ReleaseGuard Cloud

> 🔒 Advanced capabilities available in [ReleaseGuard Cloud](https://releaseguard.dev/cloud).

- **Obfuscation `medium` / `aggressive`** — control flow flattening, opaque predicates, LLVM passes
- **License enforcement server** — online, offline, time-bound, machine-fingerprinted
- **Managed DRM profiles** per language and ecosystem
- **Managed decompilation resistance** profiles
- **SLSA Provenance level 3** (hosted builder)
- **KMS signing** (AWS, GCP, Azure, HashiCorp Vault)
- **Org-wide policy registry** with inheritance
- **Waiver and release approval workflows**
- **Historical evidence store** and cross-repo dashboards
- **SBOM registry** with diff, CVE search, and vendor submission
- **SSO** (SAML / OIDC), compliance reports (SOC 2, ISO 27001, NTIA)

---

## Add to Your README

Show that your release is clean:

```markdown
[\![ReleaseGuard](https://img.shields.io/badge/releaseguard-passing-brightgreen?logo=shield&logoColor=white)](https://github.com/Helixar-AI/ReleaseGuard)
```

Renders as: [\![ReleaseGuard](https://img.shields.io/badge/releaseguard-passing-brightgreen?logo=shield&logoColor=white)](https://github.com/Helixar-AI/ReleaseGuard)

---

## GitHub Action

> **Always pin to a commit SHA** — mutable tags can be moved. Replace `<SHA>` with
> the SHA of the release you want, e.g. `229a90dff5a31d7805e5df43bb9230f9fe5ec75c` for v0.1.2.

```yaml
- uses: Helixar-AI/ReleaseGuard@<SHA>  # vX.Y.Z
  with:
    path: ./dist
    cbom: true
    sbom: true
    fix: true
    sign: keyless
    format: sarif
```

**CLI flags reference** (for direct use of the `releaseguard` binary):

| Command | Key flags |
|---|---|
| `releaseguard check <path>` | `--format <cli\|json\|sarif\|markdown\|html>`, `--out <file>`, `--config <file>`, `--cbom`, `--cbom-out <file>` |
| `releaseguard sbom <path>` | `--format <cyclonedx\|spdx\|releaseguard-json>`, `--out <file>`, `--enrich-cve`, `--cbom`, `--cbom-out <file>` |
| `releaseguard fix <path>` | `--dry-run` |
| `releaseguard obfuscate <path>` | `--level <none\|light\|medium\|aggressive>` |
| `releaseguard sign <artifact>` | `--mode <keyless\|local>`, `--key <file>` |

> **Note:** `--fail-on` is **not** a CLI flag. Severity gating (which findings
> fail the build) is configured in `.releaseguard.yml` under `policy.fail_on`.
> The `fail-on` input on the GitHub Action is documentation-only and does not
> pass any flag to the CLI.

## Cryptographic bill of materials

ReleaseGuard can inventory cryptographic assets and write a CycloneDX 1.6 JSON CBOM. This feature is opt-in. Use `--cbom` for one command or set `cbom.enabled: true` in `.releaseguard.yml`.

```bash
releaseguard check ./dist --cbom
releaseguard sbom . --cbom
releaseguard check ./dist --cbom --cbom-out ./reports/crypto.cdx.json
```

`check --cbom` writes the CBOM and adds crypto findings before policy evaluation. `sbom --cbom` also writes the CBOM, but does not evaluate policy. Run `releaseguard sbom . --cbom` at the project root to improve library coverage from root lockfiles and Go build information.

| Command | Flag | Default and behavior |
|---|---|---|
| `releaseguard check <path>` or `releaseguard sbom <path>` | `--cbom` | Defaults to `false`. If the flag is not set, `cbom.enabled` controls whether the inventory runs. Explicit `--cbom=false` disables it even when config enables it. |
| `releaseguard check <path>` or `releaseguard sbom <path>` | `--cbom-out <file>` | The flag path takes precedence, then `cbom.output`, then `<output.directory>/cbom.cdx.json`. |

With the default `output.directory` of `./.releaseguard` and no `cbom.output`, the CBOM is written to `./.releaseguard/cbom.cdx.json`. The CycloneDX SBOM defaults to `./.releaseguard/sbom.cdx.json`. The previous ReleaseGuard JSON shape is written to `sbom.releaseguard.json` with `--format releaseguard-json`; `--format spdx` writes `sbom.spdx.json` in that same internal JSON shape and emits a warning.

`check` exits with code 1 for a policy failure or command error, and code 0 for a pass or warning. `sbom --cbom` does not evaluate crypto findings against policy. It exits with code 0 on success and code 1 when generation returns an error.

### Configuration and findings

The CBOM defaults are shown below. `cbom.output` is empty by default, so `output.directory` supplies the output location. Allowed severity values are `pass`, `info`, `low`, `medium`, `high`, and `critical`.

```yaml
cbom:
  enabled: false
  output: ""
  max_file_size_mb: 16
  severities:
    post_quantum: pass
    hybrid: pass
    classical_interim: low
    classical_priority_signature: medium
    classical_priority_key_exchange: high
    deprecated: high
    ca_bundle: info
    unclassified: info

output:
  directory: ./.releaseguard
```

| Classification or rule | Default severity | Detection note |
|---|---|---|
| `post-quantum` | `pass` | - |
| `hybrid` | `pass` | - |
| `classical-interim` | `low` | - |
| `classical-priority`, signature or undetermined usage | `medium` | - |
| `classical-priority`, key-exchange usage | `high` | - |
| `deprecated` | `high` | - |
| `certificate-bundle` | `info` | - |
| `unclassified` | `info` | - |
| `RG-CRYPTO-033`, deprecated TLS protocol below version 1.2 | `high` | Detection not implemented in this version. |
| `RG-CRYPTO-034`, deprecated JWT `alg` `none` | `critical` (intended default) | Detection not implemented in this version. |

A certificate bundle with deprecated members uses the configured `deprecated` severity.

`pass` suppresses a crypto finding. Algorithm, library, and signing-scheme components do not produce crypto findings. The algorithm catalogue also contains entries marked as not implemented; the parser does not identify these groups:

| Detection group | Class | Status |
|---|---|---|
| The `SLH-DSA` algorithm record | `post-quantum` | Detection not implemented in this version. |
| Hybrid TLS key exchanges using P-256 with ML-KEM-768, Curve25519 with ML-KEM-768, and P-384 with ML-KEM-1024 | `hybrid` | Detection not implemented in this version. Protocol negotiation is outside the inventory parser. |
| The hybrid SSH key exchange and X-Wing keys | `hybrid` | Detection not implemented in this version. The parser does not identify this SSH key exchange or X-Wing keys. |

Crypto findings include a rule ID. Rule versions are carried by crypto findings only. The default `policy.fail_on` list fails `critical` and `high` findings and findings in the `secret` category. A `policy.fail_on` list in the config file is merged with the default list by position: each entry is combined with the default entry at the same index, and the list is cut to the length given. An entry that sets only `category` therefore also keeps that position's default `severity`. Write every gate in full, as in the example below. A `category: crypto` gate fails on every crypto finding regardless of severity, including `info` findings such as CA bundles and unclassified material. For example, this keeps all defaults and adds the crypto category gate:

```yaml
policy:
  fail_on:
    - severity: critical
    - severity: high
    - category: secret
    - category: crypto
```

Because a category gate also fails on `info` findings, prefer severity gates with `cbom.severities` overrides for more selective crypto gating. Setting a severity to `pass` suppresses findings for that classification. Crypto findings are excluded from GitHub issue creation.

The CBOM includes certificate subject and issuer names. Review them before sharing the output. Private key bytes are not included in the CBOM; key references use fingerprints. The `signing.mode` config value defaults to `keyless` and must be `keyless` or `local`; another value causes config loading to fail.

### Scope and limits

Checked: X.509 certificates, private and public keys and Diffie-Hellman parameters in PEM form inside text files, including PEM text stored with escaped line breaks inside JSON strings; certificates and keys in DER form in files with the extensions `.der`, `.cer`, `.crt`, `.key`, `.p8` and `.pk8`; packages in dependency lockfiles at the scan root that match the crypto library catalogue; Go build information in Go binaries.

Recorded, not parsed: encrypted private keys; OpenSSH private key containers; OpenPGP blocks; PKCS#12 and Java keystore files. These are listed with the algorithm not determined.

Not checked: the contents of archives; TLS and other protocol configuration; JSON Web Tokens; cryptography compiled into binaries other than Go build information; algorithms negotiated at run time; source code; files over the configured size limit and files in excluded paths.

Lockfiles are often absent from a build output directory, in which case no library entries are listed. A `go.sum` file lists every module version in the module graph, including versions that were not built; Go build information is used in its place when a Go binary is present.

This inventory does not prove that a listed algorithm is used, that an unlisted algorithm is absent, or that any key or certificate is valid or trusted. A library entry states what the library version implements, not what the release calls. Classical public-key algorithms listed here are quantum-vulnerable and published guidance sets transition dates; the output records the source and status of that guidance. The catalogue version is 1.0.0, and output records the Go standard library runtime version used for parsing.

Known limits:

- Secret-scan redaction does not cover PEM blocks over 500 lines in narrow-wrapped layout, lowercase PEM labels, or `.ppk` files.
- Go builds using `GOEXPERIMENT` are rated by toolchain version only.
- When the same CA bundle is found in several files, the grouped asset records one file digest.
- `.p12`, `.pfx`, and `.jks` files are listed as unclassified without being read.

### Deterministic output

For repeated runs with the same input path, input contents and modification times, the same ReleaseGuard binary, command arguments and `SOURCE_DATE_EPOCH` produce the same bytes for outputs marked `Yes` in the table. The CBOM, CycloneDX SBOM and SARIF report do not depend on file modification times or on the absolute location of the input directory. The CLI, Markdown, HTML and JSON reports print the scanned path, and the JSON report also records modification times. Without `SOURCE_DATE_EPOCH`, CycloneDX documents omit the timestamp and the JSON report carries three wall-clock values; the other report formats carry none.

| Output | `SOURCE_DATE_EPOCH` unset | `SOURCE_DATE_EPOCH` set |
|---|---|---|
| `cbom.cdx.json` | Yes | Yes |
| `sbom.cdx.json` | Yes | Yes |
| SARIF report | Yes | Yes |
| CLI report | Yes | Yes |
| Markdown report | Yes | Yes |
| HTML report | Yes | Yes |
| `crypto` object in the JSON report | Yes | Yes |
| Whole JSON report from `check --format json` | No, it has three wall-clock values | Yes |
| `sbom.releaseguard.json` and `--format spdx` output | No, they retain generated time and component-order behavior | No, these previous formats are unchanged |

When set, `SOURCE_DATE_EPOCH` must be a non-negative integer whose timestamp year is at most 9999. It supplies `timestamp`, `manifest.generated_at`, and `policy_result.timestamp` in the `check` result and the CycloneDX `metadata.timestamp`. A non-integer, negative, or out-of-range value, including one that produces a year above 9999, makes `check` exit with code 1 before scanning; CycloneDX output also exits with code 1 for an invalid or out-of-range value. When unset, `check` timestamps use wall-clock time and CycloneDX output omits its timestamp.

---

## Use with OpenClaw

Install the ReleaseGuard skill from [ClawHub](https://github.com/openclaw/clawhub):

```bash
clawhub install releaseguard
```

Then just ask your agent in plain English:

> *"Scan my ./dist folder for secrets and misconfigs"*
> *"Generate an SBOM for this release"*
> *"Sign the artifact and attest provenance"*
> *"Run the full hardening pipeline on ./dist"*

The skill maps natural language to the full `releaseguard` CLI — check, fix, sbom, sign, attest, verify, report, and vex — and installs the binary automatically if it isn't present.

**Publish your own skill** — the source is at [`skills/releaseguard/SKILL.md`](skills/releaseguard/SKILL.md).

---

## Configuration

```yaml
# .releaseguard.yml
version: 2
project:
  name: my-app
scanning:
  secrets:
    enabled: true
  metadata:
    enabled: true
    fail_on_source_maps: true
  file_size:
    enabled: true
    max_file_bytes: 10485760    # 10 MiB per file
    max_total_bytes: 104857600  # 100 MiB total bundle
    per_extension:
      ".wasm": 52428800         # 50 MiB override for WebAssembly
transforms:
  remove_source_maps: true
  add_checksums: true
policy:
  fail_on:
    - severity: critical
    - category: secret
```

See [docs/config-schema.md](docs/config-schema.md) for the full schema reference.

---

## GitHub Issue Integration

ReleaseGuard can automatically create a GitHub issue when critical vulnerabilities are detected during a scan. This gives your team immediate visibility into what blocked the release and actionable remediation steps — without leaving GitHub.

### How It Works

1. ReleaseGuard scans your release artifacts as part of CI
2. A critical (or configured severity) vulnerability is found
3. The release build **fails**
4. ReleaseGuard automatically creates a GitHub issue with:
   - Full finding details (severity, category, file path, line number)
   - Evidence snippets for each finding
   - Recommended fixes and remediation guidance
   - Category-specific playbooks (e.g. secret rotation steps)
   - Whether the finding can be auto-fixed with `releaseguard fix`
5. Artifacts are dropped and CI reports failure

### Configuration

Add the `integrations.github_issues` section to your `.releaseguard.yml`:

```yaml
# .releaseguard.yml
version: 2
project:
  name: my-app

policy:
  fail_on:
    - severity: critical

integrations:
  github_issues:
    enabled: true
    severities:
      - critical       # Create issues for critical findings
      - high           # Optionally include high severity too
    labels:
      - security
      - releaseguard
    assignees:
      - your-github-username
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `enabled` | `bool` | Yes | Set to `true` to enable automatic issue creation |
| `severities` | `string[]` | Yes | Severity levels that trigger issue creation (e.g. `critical`, `high`, `medium`, `low`) |
| `labels` | `string[]` | No | Labels to apply to created issues |
| `assignees` | `string[]` | No | GitHub usernames to assign to created issues |

### Authentication

ReleaseGuard needs a GitHub token with `issues:write` permission on the target repository.

**In CI (GitHub Actions):**

```yaml
- uses: Helixar-AI/ReleaseGuard@<SHA>
  with:
    path: ./dist
  env:
    RELEASEGUARD_GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
    RELEASEGUARD_REPO: ${{ github.repository }}
```

The built-in `GITHUB_TOKEN` works for creating issues in the same repository. For cross-repo issue creation, use a personal access token or GitHub App token with the appropriate permissions.

**Locally:**

```bash
export RELEASEGUARD_GITHUB_TOKEN="ghp_..."
export RELEASEGUARD_REPO="owner/repo"
releaseguard check ./dist
```

### Disabling Issue Creation

Set `enabled: false` in your config, or simply omit the `integrations.github_issues` section entirely:

```yaml
integrations:
  github_issues:
    enabled: false
```

> **Future roadmap:** Issue creation will be extensible to other systems (Jira, Linear, etc.) via the `integrations` config block.

---

## Documentation

- [Architecture](docs/architecture.md)
- [Policy Model](docs/policy-model.md)
- [Config Schema](docs/config-schema.md)
- [SBOM](docs/sbom.md)
- [Signing](docs/signing.md)
- [Obfuscation](docs/obfuscation.md)
- [DRM](docs/drm.md)

---

## Contributing

```bash
git clone https://github.com/Helixar-AI/ReleaseGuard
cd ReleaseGuard
make dev-setup
make test
make build
```

Issues and PRs are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

> Built by [Helixar AI](https://helixar.ai) · [ReleaseGuard Cloud →](https://releaseguard.dev/cloud)
