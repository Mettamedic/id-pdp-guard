//! End-to-end pseudonymization and re-identification walkthrough for `id-pdp-guard`.
//!
//! Run with:
//! `cargo run --release -p id-pdp-guard --example audit_journey`
//!
//! All records below are generic synthetic fixtures (no real personal data).

use id_pdp_guard::{GuardConfig, PiiKind, PseudonymVault};
use serde_json::json;
use std::time::Instant;

fn main() {
    let config = GuardConfig::new()
        .with_context_cues(true)
        .with_prefix("RM-2026-", PiiKind::Nrm)
        .with_prefix("REG/2026/", PiiKind::RegistrationNo)
        .with_prefix("KSR-", PiiKind::ReceiptNo);

    let labeled_context = "\
Nama Pasien: Budi Santoso
NRM: RM-2026-000123
NIK: 3171011205900001
No. BPJS: 0001234567890
No. HP: 081234567890
Email: budi.santoso@example.test
Alamat: Jl. Merdeka No. 10, Jakarta Pusat
Tgl Lahir: 1990-05-12
Keluhan utama: demam dan batuk 3 hari
Diagnosa: J06.9 Acute upper respiratory infection";

    let user_prompt = "Ringkas riwayat Budi Santoso (RM-2026-000123) untuk kunjungan REG/2026/12/0042 dan kuitansi KSR-0001.";

    let structured_record = json!({
        "pasien_nama": "Budi Santoso",
        "pasien_nrm": "RM-2026-000123",
        "dokter": "dr. Sari Wulandari",
        "no_reg": "REG/2026/12/0042",
        "no_bukti": "KSR-0001",
        "nik": "3171011205900001",
        "no_bpjs": "0001234567890",
        "no_hp": "081234567890",
        "email": "budi.santoso@example.test",
        "alamat": "Jl. Merdeka No. 10, Jakarta Pusat",
        "tgl_lahir": "1990-05-12",
        "diagnosis": "J06.9 Acute upper respiratory infection",
        "snomed_code": "404684003",
        "medication": "Paracetamol 500mg 3x1",
        "amount_idr": 150000
    });

    let t_mask = Instant::now();
    let mut vault = PseudonymVault::with_config(config);
    vault.ingest_labeled_text(labeled_context);
    vault.ingest_json(&structured_record);

    let outbound_context = vault.pseudonymize_text(labeled_context);
    let outbound_prompt = vault.pseudonymize_text(user_prompt);
    let outbound_record = vault.pseudonymize_json(&structured_record);
    let mask_us = t_mask.elapsed().as_micros();

    let llm_tool_call = json!({
        "query": "[PASIEN_1]",
        "nrm": "[NRM_1]",
        "no_reg": "[REG_1]"
    });
    let llm_reply = "Ringkasan [PASIEN_1] (NRM [NRM_1], kunjungan [REG_1], dokter [DOKTER_1]): diagnosis J06.9 (SNOMED 404684003), terapi Paracetamol 500mg 3x1, total Rp 150.000 ([BUKTI_1]).";

    let t_restore = Instant::now();
    let restored_tool_call = vault.reidentify_json(&llm_tool_call);
    let restored_reply = vault.reidentify_text(llm_reply);
    let restore_us = t_restore.elapsed().as_micros();

    let outbound_wire = format!("{outbound_context}\n{outbound_prompt}\n{outbound_record}");
    let sensitive_values = [
        "Budi Santoso",
        "dr. Sari Wulandari",
        "RM-2026-000123",
        "REG/2026/12/0042",
        "KSR-0001",
        "3171011205900001",
        "0001234567890",
        "081234567890",
        "budi.santoso@example.test",
        "Jl. Merdeka No. 10, Jakarta Pusat",
        "1990-05-12",
    ];
    let leaked = sensitive_values
        .iter()
        .filter(|v| outbound_wire.contains(**v))
        .count();

    println!("=== id-pdp-guard Audit Walkthrough (Synthetic Fixture) ===\n");
    println!("1. Vault Registry (audit-safe, zero raw PII):");
    for (token, kind) in vault.registered_tokens() {
        println!("   {token:<14} <- {kind:?}");
    }
    println!("\n2. Outbound LLM Prompt:\n   {outbound_prompt}");
    println!(
        "\n3. Outbound Structured Payload:\n{}",
        serde_json::to_string_pretty(&outbound_record).unwrap()
    );
    println!("\n4. LLM Raw Reply:\n   {llm_reply}");
    println!("\n5. Re-identified Local Output:\n   {restored_reply}");
    println!(
        "\nVerdict: {} | leaked={}/{} | entities={} | mask={}us | restore={}us",
        if leaked == 0 { "PASS" } else { "FAIL" },
        leaked,
        sensitive_values.len(),
        vault.stats().unique_entities,
        mask_us,
        restore_us
    );

    assert_eq!(leaked, 0);
    assert!(outbound_wire.contains("J06.9"));
    assert!(outbound_wire.contains("404684003"));
    assert_eq!(restored_tool_call["query"], "Budi Santoso");
    assert_eq!(restored_tool_call["nrm"], "RM-2026-000123");
    assert_eq!(restored_tool_call["no_reg"], "REG/2026/12/0042");
    assert!(restored_reply.contains("Budi Santoso"));
    assert!(restored_reply.contains("dr. Sari Wulandari"));
    assert!(restored_reply.contains("KSR-0001"));
}
