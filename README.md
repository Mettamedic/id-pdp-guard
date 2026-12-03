# id-pdp-guard

**Zero-ML, sub-50µs reversible PII pseudonymization & de-identification in Rust for Indonesian healthcare and UU PDP No. 27/2022 compliance before LLM inference.**

[![CI](https://github.com/Mettamedic/id-pdp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Mettamedic/id-pdp-guard/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

---

## Why `id-pdp-guard`?

Under **UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi (UU PDP)** (Pasal 4 & Pasal 56) and **Permenkes No. 24 Tahun 2022 tentang Rekam Medis**, patient health records and direct identifiers (Nama, NIK, No. BPJS, NRM, Alamat, No. HP, Tanggal Lahir, Email, Paspor/KITAS) are strictly protected. Sending raw patient records directly to external LLM APIs creates cross-border personal data transfer and compliance risks.

`id-pdp-guard` sits deterministically at your outbound LLM boundary:

1. **Pseudonymizes** Indonesian PII into stable placeholders (`[PASIEN_1]`, `[NIK_1]`, `[BPJS_1]`, `[NRM_1]`, `[DOKTER_1]`, `[REG_1]`, `[BUKTI_1]`, `[HP_1]`, `[ALAMAT_1]`, `[EMAIL_1]`, `[TGL_LAHIR_1]`, `[NPWP_1]`, `[PASPOR_1]`) before leaving your server.
2. **Preserves** clinical terminology (`ICD-10`, `SNOMED CT`, `SDKI/SIKI`, drug names, billing amounts) with **0% false positives** so LLM clinical reasoning stays accurate.
3. **Re-identifies** both LLM text replies and tool-call JSON arguments locally before returning to your database, MCP tools, or user UI.

### Key Highlights

- **Zero ML / Zero GPU / Zero Network:** Pure Rust (`#![forbid(unsafe_code)]`), only depends on `serde` and `serde_json`.
- **Kemendagri-Aware NIK Validation:** Validates 16-digit Indonesian NIK against official Kemendagri province codes and birth-date segments (`DD` 01–31 male / 41–71 female, `MM` 01–12), preventing false positives on timestamps (`2026...`) or SNOMED CT codes.
- **3-Layer Hybrid Architecture:**
  - **Layer 1 (Structured JSON + Labeled Context):** Automatic `camelCase` / `PascalCase` / `kebab-case` -> `snake_case` normalization, built-in Indonesian SIMRS/RME keys (covering common hospital, clinic, and standard FHIR/RME schemas), plus catalog-awareness so `{ "kode": "J06.9", "nama": "Acute upper respiratory infection" }` is never mistaken for a patient name.
  - **Layer 2 (Context-Cued Generic Scanner):** Format-agnostic scanner for multi-vendor Indonesian number sequences (`NRM`, `No. RM`, `No. Reg`, `No. Bukti`, `BPJS`, `Paspor`, `KITAS`).
  - **Layer 3 (Extensible Vendor `GuardConfig`):** Register custom JSON keys, custom labels, and custom number-sequence prefixes per hospital/clinic without forking.

---

## Measured Benchmark (Release Build)

Evaluated locally on **999 real Indonesian Puskesmas patient records** paired with **999 real clinical complaints**, **999 real ICD-10 diagnoses**, and **4,000 multi-vendor number sequences**:

| Configuration | Structured MCP + Screen PII Caught | Multi-Vendor Cue Text Caught | Bare Codes (No Cue) Caught | False Positives (999 Complaints / 999 ICD-10) | Avg / p95 Latency |
| --- | ---: | ---: | ---: | ---: | ---: |
| **L0 Baseline (No Guard)** | 0.00% | 0.00% | 0.00% | 0 / 0 | 1.7 µs / 2 µs |
| **L1 Only (JSON + Labels)** | **100.00%** | 0.00% | 0.00% | **0 / 0** | 19.6 µs / 23 µs |
| **L1 + L2 (Default)** | **100.00%** | **100.00%** | 0.00% | **0 / 0** | **32.2 µs / 38 µs** |
| **L1 + L2 + L3 (+ Custom Prefix)** | **100.00%** | **100.00%** | **100.00%** | **0 / 0** | **49.2 µs / 68 µs** |

---

## Quick Start

Add to your `Cargo.toml`:

```toml
[dependencies]
id-pdp-guard = { git = "https://github.com/Mettamedic/id-pdp-guard" }
```

Basic usage:

```rust
use id_pdp_guard::{GuardConfig, PiiKind, PseudonymVault};
use serde_json::json;

fn main() {
    // Default (L1 + L2) works out of the box; optionally register vendor-specific keys/prefixes (L3).
    let config = GuardConfig::new()
        .with_json_key("nm_pasien", PiiKind::PatientName)
        .with_prefix("RM-2026-", PiiKind::Nrm);

    let mut vault = PseudonymVault::with_config(config);

    let record = json!({
        "pasien_nama": "Budi Santoso",
        "pasien_nrm": "RM-2026-000123",
        "nik": "3171011205900001",
        "no_bpjs": "0001234567890",
        "diagnosis": "J06.9 Acute upper respiratory infection",
        "snomed_code": "404684003"
    });

    vault.ingest_json(&record);
    let safe_outbound = vault.pseudonymize_json(&record);
    // Outbound JSON has "[PASIEN_1]", "[NRM_1]", "[NIK_1]", "[BPJS_1]" while "J06.9" and "404684003" stay intact.

    // Send `safe_outbound` to your LLM, then restore the reply locally:
    let llm_reply = "Ringkasan [PASIEN_1] (NRM [NRM_1]): diagnosis J06.9.";
    let restored = vault.reidentify_text(llm_reply);
    assert_eq!(restored, "Ringkasan Budi Santoso (NRM RM-2026-000123): diagnosis J06.9.");
}
```

Run the interactive audit walkthrough:

```bash
cargo run --release --example audit_journey
```

---

## Legal Disclaimer

`id-pdp-guard` is a technical *privacy-by-design* mitigation tool (pseudonymization / de-identification) aligned with **UU PDP No. 27 Tahun 2022 Pasal 35**. Under UU PDP, pseudonymized data where the mapping key still exists remains personal data under the Data Controller's governance. Combine this library with appropriate legal bases (Pasal 20 & Pasal 56 UU PDP), access controls, and local data residency for public health facilities (PP No. 71/2019 Pasal 20 & PMK No. 24/2022 Pasal 22).

## Built by MettaMedic

Maintained by [MettaMedic](https://github.com/Mettamedic) for Indonesia's digital healthcare ecosystem (Puskesmas, Klinik, Praktik Dokter, dan Apotek). Contributions for additional Indonesian SIMRS schemas, hospital NRM formats, and language bindings (WASM/Node/Python) are welcome.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
