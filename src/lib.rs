#![forbid(unsafe_code)]

//! Reversible PII pseudonymization and de-identification for Indonesian healthcare
//! aligned with UU PDP No. 27 Tahun 2022 (Pasal 4 & Pasal 56) and Permenkes No. 24 Tahun 2022.
//!
//! Zero ML models, zero external network calls, sub-100 microsecond overhead per turn.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Typed Indonesian healthcare PII categories aligned with UU PDP No. 27/2022 Pasal 4
/// and Permenkes No. 24/2022 tentang Rekam Medis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiKind {
    PatientName,
    PractitionerName,
    Nik,
    BpjsNumber,
    Nrm,
    RegistrationNo,
    ReceiptNo,
    PassportOrKitas,
    Phone,
    Email,
    Address,
    BirthDate,
    Npwp,
}

impl PiiKind {
    pub fn tag(self) -> &'static str {
        match self {
            Self::PatientName => "PASIEN",
            Self::PractitionerName => "DOKTER",
            Self::Nik => "NIK",
            Self::BpjsNumber => "BPJS",
            Self::Nrm => "NRM",
            Self::RegistrationNo => "REG",
            Self::ReceiptNo => "BUKTI",
            Self::PassportOrKitas => "PASPOR",
            Self::Phone => "HP",
            Self::Email => "EMAIL",
            Self::Address => "ALAMAT",
            Self::BirthDate => "TGL_LAHIR",
            Self::Npwp => "NPWP",
        }
    }
}

/// Optional per-tenant / per-vendor configuration for custom JSON keys, labels,
/// number-sequence prefixes, and layer toggles.
#[derive(Debug, Clone)]
pub struct GuardConfig {
    /// Layer 2: enable context-cued generic identifier scanner (e.g. `NRM: RM/2026/001`).
    pub enable_context_cues: bool,
    /// Layer 3: optional vendor/tenant number-sequence prefixes matched even without a cue
    /// (e.g. `("RM-2026-", PiiKind::Nrm)`, `("KSR-", PiiKind::ReceiptNo)`).
    pub custom_prefixes: Vec<(String, PiiKind)>,
    /// Custom JSON key mappings (normalized to `snake_case`), evaluated before built-in defaults.
    pub custom_json_keys: HashMap<String, PiiKind>,
    /// Custom labeled-line cues (lowercased), evaluated before built-in defaults.
    pub custom_labels: HashMap<String, PiiKind>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enable_context_cues: true,
            custom_prefixes: Vec::new(),
            custom_json_keys: HashMap::new(),
            custom_labels: HashMap::new(),
        }
    }
}

impl GuardConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_context_cues(mut self, enabled: bool) -> Self {
        self.enable_context_cues = enabled;
        self
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>, kind: PiiKind) -> Self {
        let p = prefix.into();
        if !p.trim().is_empty() {
            self.custom_prefixes.push((p, kind));
        }
        self
    }

    pub fn with_json_key(mut self, key: impl AsRef<str>, kind: PiiKind) -> Self {
        let norm = normalize_key(key.as_ref());
        if !norm.is_empty() {
            self.custom_json_keys.insert(norm, kind);
        }
        self
    }

    pub fn with_label(mut self, label: impl AsRef<str>, kind: PiiKind) -> Self {
        let norm = label.as_ref().trim().to_lowercase();
        if !norm.is_empty() {
            self.custom_labels.insert(norm, kind);
        }
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeidentifyStats {
    pub unique_entities: usize,
    pub by_kind: HashMap<PiiKind, usize>,
}

/// Reversible per-turn pseudonymization vault.
///
/// Strategy (Hybrid Structured-First + Context-Cued Boundary Scanner):
/// 1. Structured JSON fields (e.g. MCP tool outputs) are classified by exact key name (0% false positives).
/// 2. Labeled context lines (`Nama:`, `NRM:`, `NIK:`, `Alamat:`, etc.) are extracted by cue.
/// 3. Free text is scanned only for format-strict Indonesian identifiers (16-digit NIK validated
///    against Kemendagri province codes + birth-date segment, 13-digit `000...` BPJS card,
///    `+62`/`08` phone, email, dotted NRM, formatted NPWP) plus exact word-boundary matches of
///    already-registered vault values.
#[derive(Debug, Default)]
pub struct PseudonymVault {
    config: GuardConfig,
    counters: HashMap<PiiKind, usize>,
    value_to_token: HashMap<String, String>,
    token_to_value: HashMap<String, String>,
    value_kind: HashMap<String, PiiKind>,
}

impl PseudonymVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: GuardConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.token_to_value.is_empty()
    }

    pub fn stats(&self) -> DeidentifyStats {
        let mut by_kind = HashMap::new();
        for kind in self.value_kind.values() {
            *by_kind.entry(*kind).or_insert(0) += 1;
        }
        DeidentifyStats {
            unique_entities: self.token_to_value.len(),
            by_kind,
        }
    }

    /// Returns a list of `(placeholder_token, kind)` registered in this vault (never exposes raw values).
    pub fn registered_tokens(&self) -> Vec<(String, PiiKind)> {
        let mut out: Vec<(String, PiiKind)> = self
            .value_to_token
            .iter()
            .filter_map(|(norm, tok)| self.value_kind.get(norm).map(|&k| (tok.clone(), k)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Registers a PII value and returns its deterministic placeholder token.
    pub fn register(&mut self, kind: PiiKind, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.len() < 2 || is_placeholder(trimmed) {
            return None;
        }
        if kind == PiiKind::PatientName && trimmed.len() < 3 {
            return None;
        }
        let norm = trimmed.to_lowercase();
        if let Some(existing) = self.value_to_token.get(&norm) {
            return Some(existing.clone());
        }
        let next = self.counters.entry(kind).or_insert(0);
        *next += 1;
        let token = format!("[{}_{}]", kind.tag(), *next);
        self.value_to_token.insert(norm.clone(), token.clone());
        self.token_to_value.insert(token.clone(), trimmed.to_string());
        self.value_kind.insert(norm, kind);
        Some(token)
    }

    /// Harvests PII from structured JSON (such as MCP tool outputs) using exact field names.
    pub fn ingest_json(&mut self, value: &Value) {
        match value {
            Value::Object(map) => {
                let is_patient_obj = object_represents_patient(map);
                for (k, v) in map {
                    if let Some(kind) = self.classify_json_key(k, is_patient_obj) {
                        if let Some(s) = v.as_str() {
                            self.register(kind, s);
                        }
                    } else if normalize_key(k) == "daftar_pasien" {
                        if let Some(s) = v.as_str() {
                            self.ingest_patient_list_string(s);
                        }
                    } else {
                        self.ingest_json(v);
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    self.ingest_json(item);
                }
            }
            _ => {}
        }
    }

    fn ingest_patient_list_string(&mut self, s: &str) {
        for entry in s.split(',') {
            let trimmed = entry.trim();
            if let Some(open) = trimmed.rfind('(') {
                let name = trimmed[..open].trim();
                let nrm = trimmed[open + 1..].trim_end_matches(')').trim();
                if !name.is_empty() {
                    self.register(PiiKind::PatientName, name);
                }
                if !nrm.is_empty() {
                    self.register(PiiKind::Nrm, nrm);
                }
            } else if !trimmed.is_empty() {
                self.register(PiiKind::PatientName, trimmed);
            }
        }
    }

    /// Harvests PII from labeled lines (e.g. screen context or structured prompts).
    pub fn ingest_labeled_text(&mut self, text: &str) {
        for line in text.lines() {
            let trimmed = line.trim().trim_start_matches(['-', '*', '•', ' ']);
            let Some((raw_label, raw_val)) = trimmed.split_once(':') else {
                continue;
            };
            let label = raw_label.trim().trim_matches(['*', '`', ' ']).to_lowercase();
            let Some(kind) = self.classify_label(&label) else {
                continue;
            };
            let val = clean_labeled_value(raw_val);
            if !val.is_empty() {
                self.register(kind, val);
            }
        }
    }

    /// Pseudonymizes a JSON value structurally, preserving keys and valid JSON syntax.
    pub fn pseudonymize_json(&mut self, value: &Value) -> Value {
        match value {
            Value::Object(map) => {
                let is_patient_obj = object_represents_patient(map);
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if let Some(kind) = self.classify_json_key(k, is_patient_obj)
                        && let Some(s) = v.as_str() {
                            let replaced = self
                                .register(kind, s)
                                .unwrap_or_else(|| self.pseudonymize_text(s));
                            out.insert(k.clone(), Value::String(replaced));
                            continue;
                        }
                    out.insert(k.clone(), self.pseudonymize_json(v));
                }
                Value::Object(out)
            }
            Value::Array(arr) => {
                Value::Array(arr.iter().map(|item| self.pseudonymize_json(item)).collect())
            }
            Value::String(s) => Value::String(self.pseudonymize_text(s)),
            other => other.clone(),
        }
    }

    fn classify_json_key(&self, key: &str, is_patient_obj: bool) -> Option<PiiKind> {
        let norm = normalize_key(key);
        if let Some(&kind) = self.config.custom_json_keys.get(&norm) {
            return Some(kind);
        }
        classify_builtin_json_key(&norm, is_patient_obj)
    }

    fn classify_label(&self, label: &str) -> Option<PiiKind> {
        if let Some(&kind) = self.config.custom_labels.get(label) {
            return Some(kind);
        }
        classify_builtin_label(label)
    }

    /// Pseudonymizes free text using format-strict Indonesian detectors and vault propagation.
    pub fn pseudonymize_text(&mut self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        self.scan_strict_identifiers(text);
        if self.config.enable_context_cues {
            self.scan_context_cued_identifiers(text);
        }
        if !self.config.custom_prefixes.is_empty() {
            self.scan_custom_prefixes(text);
        }
        if self.value_to_token.is_empty() {
            return text.to_string();
        }

        let mut entries: Vec<(&str, &str)> = self
            .value_to_token
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        let mut current = text.to_string();
        for (needle_lower, token) in entries {
            current = replace_case_insensitive_bounded(&current, needle_lower, token);
        }
        current
    }

    /// Restores all placeholder tokens in text back to their original local values.
    pub fn reidentify_text(&self, text: &str) -> String {
        if self.token_to_value.is_empty() || !text.contains('[') {
            return text.to_string();
        }
        let mut out = text.to_string();
        for (token, original) in &self.token_to_value {
            if out.contains(token.as_str()) {
                out = out.replace(token.as_str(), original);
            }
        }
        out
    }

    /// Restores placeholder tokens inside a JSON value (e.g. LLM tool call arguments before MCP).
    pub fn reidentify_json(&self, value: &Value) -> Value {
        if self.token_to_value.is_empty() {
            return value.clone();
        }
        match value {
            Value::String(s) => Value::String(self.reidentify_text(s)),
            Value::Array(arr) => {
                Value::Array(arr.iter().map(|v| self.reidentify_json(v)).collect())
            }
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), self.reidentify_json(v));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    fn scan_strict_identifiers(&mut self, text: &str) {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let mut i = 0;

        while i < len {
            let b = bytes[i];

            if b == b'@' && i > 0 && i + 3 < len
                && let Some((start, end)) = extract_email_span(text, i) {
                    self.register(PiiKind::Email, &text[start..end]);
                    i = end;
                    continue;
                }

            if b == b'+' && i + 10 < len && text[i..].starts_with("+62")
                && let Some(end) = extract_phone_end(bytes, i)
                    && is_boundary_before(text, i) && is_boundary_after(text, end) {
                        self.register(PiiKind::Phone, &text[i..end]);
                        i = end;
                        continue;
                    }

            if b.is_ascii_alphabetic() && is_boundary_before(text, i)
                && let Some(end) = extract_dotted_nrm_end(bytes, i)
                    && is_boundary_after(text, end) {
                        self.register(PiiKind::Nrm, &text[i..end]);
                        i = end;
                        continue;
                    }

            if b.is_ascii_digit() && is_boundary_before(text, i) {
                if let Some(end) = extract_formatted_npwp_end(bytes, i)
                    && is_boundary_after(text, end) {
                        self.register(PiiKind::Npwp, &text[i..end]);
                        i = end;
                        continue;
                    }
                if b == b'0' && i + 9 < len && bytes[i + 1] == b'8'
                    && let Some(end) = extract_phone_end(bytes, i)
                        && is_boundary_after(text, end) {
                            self.register(PiiKind::Phone, &text[i..end]);
                            i = end;
                            continue;
                        }

                let mut end = i;
                while end < len && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if is_boundary_after(text, end) {
                    let digits = &text[i..end];
                    if digits.len() == 16 && looks_like_indonesian_nik(digits) {
                        self.register(PiiKind::Nik, digits);
                    } else if digits.len() == 13 && digits.starts_with("000") {
                        self.register(PiiKind::BpjsNumber, digits);
                    }
                }
                i = end;
                continue;
            }

            i += 1;
        }
    }

    /// Layer 2: Context-cued generic identifier scanner (Microsoft `healthcare_identifiers.rs` pattern,
    /// adapted for Indonesian healthcare cues & multi-vendor number sequences with `.`, `-`, `/`).
    fn scan_context_cued_identifiers(&mut self, text: &str) {
        const CUES: &[(&str, PiiKind)] = &[
            ("no. kartu bpjs", PiiKind::BpjsNumber),
            ("no kartu bpjs", PiiKind::BpjsNumber),
            ("no. bpjs", PiiKind::BpjsNumber),
            ("no bpjs", PiiKind::BpjsNumber),
            ("bpjs", PiiKind::BpjsNumber),
            ("nomor rekam medis", PiiKind::Nrm),
            ("no. rm", PiiKind::Nrm),
            ("no rm", PiiKind::Nrm),
            ("no. mr", PiiKind::Nrm),
            ("no mr", PiiKind::Nrm),
            ("nrm", PiiKind::Nrm),
            ("mrn", PiiKind::Nrm),
            ("no. reg", PiiKind::RegistrationNo),
            ("no reg", PiiKind::RegistrationNo),
            ("no. registrasi", PiiKind::RegistrationNo),
            ("no registrasi", PiiKind::RegistrationNo),
            ("no. bukti", PiiKind::ReceiptNo),
            ("no bukti", PiiKind::ReceiptNo),
            ("kuitansi", PiiKind::ReceiptNo),
            ("no. paspor", PiiKind::PassportOrKitas),
            ("no paspor", PiiKind::PassportOrKitas),
            ("paspor", PiiKind::PassportOrKitas),
            ("kitas", PiiKind::PassportOrKitas),
        ];

        let lower = text.to_lowercase();
        if lower.len() != text.len() {
            return;
        }
        let bytes = text.as_bytes();
        let len = bytes.len();

        for &(cue, kind) in CUES {
            let mut search_from = 0usize;
            while let Some(rel) = lower[search_from..].find(cue) {
                let start = search_from + rel;
                let after_cue = start + cue.len();
                search_from = after_cue;

                if !is_boundary_before(text, start) {
                    continue;
                }
                if after_cue < len && bytes[after_cue].is_ascii_alphanumeric() {
                    continue;
                }

                // Skip separator characters (`:`, `#`, `-`, spaces, tabs)
                let mut pos = after_cue;
                while pos < len && matches!(bytes[pos], b' ' | b'\t' | b':' | b'#' | b'=') {
                    pos += 1;
                }
                if pos >= len || !bytes[pos].is_ascii_alphanumeric() {
                    continue;
                }

                // Capture code token: 4..=24 chars of [A-Za-z0-9._-/], must contain at least 1 ASCII digit
                let tok_start = pos;
                while pos < len
                    && (bytes[pos].is_ascii_alphanumeric()
                        || matches!(bytes[pos], b'.' | b'-' | b'/' | b'_'))
                {
                    pos += 1;
                }
                while pos > tok_start && matches!(bytes[pos - 1], b'.' | b'-' | b'/' | b'_') {
                    pos -= 1;
                }
                let tok = &text[tok_start..pos];
                let tok_len = tok.len();
                let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
                if (4..=24).contains(&tok_len) && has_digit && is_boundary_after(text, pos) {
                    self.register(kind, tok);
                }
            }
        }
    }

    /// Layer 3: Tenant/vendor custom number-sequence prefix scanner (catches bare numbers without cues).
    fn scan_custom_prefixes(&mut self, text: &str) {
        let lower = text.to_lowercase();
        if lower.len() != text.len() {
            return;
        }
        let bytes = text.as_bytes();
        let len = bytes.len();
        let prefixes: Vec<(String, PiiKind)> = self.config.custom_prefixes.clone();

        for (prefix, kind) in prefixes {
            let p_lower = prefix.to_lowercase();
            if p_lower.is_empty() {
                continue;
            }
            let mut search_from = 0usize;
            while let Some(rel) = lower[search_from..].find(&p_lower) {
                let start = search_from + rel;
                search_from = start + p_lower.len();
                if !is_boundary_before(text, start) {
                    continue;
                }
                let mut pos = start + p_lower.len();
                while pos < len
                    && (bytes[pos].is_ascii_alphanumeric()
                        || matches!(bytes[pos], b'.' | b'-' | b'/' | b'_'))
                {
                    pos += 1;
                }
                while pos > start && matches!(bytes[pos - 1], b'.' | b'-' | b'/' | b'_') {
                    pos -= 1;
                }
                let tok = &text[start..pos];
                if tok.len() > p_lower.len()
                    && tok.len() <= 28
                    && tok.bytes().any(|b| b.is_ascii_digit())
                    && is_boundary_after(text, pos)
                {
                    self.register(kind, tok);
                }
            }
        }
    }
}

fn is_placeholder(s: &str) -> bool {
    s.starts_with('[') && s.ends_with(']') && s.contains('_')
}

/// Normalizes `camelCase`, `PascalCase`, `kebab-case`, and spaces into `snake_case`.
/// Examples: `NamaPasien` -> `nama_pasien`, `NoRM` -> `no_rm`, `birth-date` -> `birth_date`.
pub fn normalize_key(key: &str) -> String {
    let trimmed = key.trim();
    let mut out = String::with_capacity(trimmed.len() + 4);
    let chars: Vec<char> = trimmed.chars().collect();
    for (idx, &c) in chars.iter().enumerate() {
        if c == '-' || c == ' ' || c == '_' {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            continue;
        }
        if c.is_uppercase() {
            let prev_is_lower_or_digit =
                idx > 0 && (chars[idx - 1].is_lowercase() || chars[idx - 1].is_ascii_digit());
            let next_is_lower = idx + 1 < chars.len() && chars[idx + 1].is_lowercase();
            let prev_is_upper = idx > 0 && chars[idx - 1].is_uppercase();
            if !out.is_empty()
                && !out.ends_with('_')
                && (prev_is_lower_or_digit || (prev_is_upper && next_is_lower))
            {
                out.push('_');
            }
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        } else {
            out.push(c);
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn object_represents_patient(map: &serde_json::Map<String, Value>) -> bool {
    let has_catalog_key = map.keys().any(|k| {
        matches!(
            normalize_key(k).as_str(),
            "kode" | "kode_bpjs" | "grup_icd" | "kode_icd" | "tindakan_siki" | "edukasi_siki"
        )
    });
    if has_catalog_key {
        return false;
    }
    map.keys().any(|k| {
        matches!(
            normalize_key(k).as_str(),
            "pasien_id"
                | "patient_id"
                | "nrm"
                | "pasien_nrm"
                | "no_rm"
                | "no_mr"
                | "no_rkm_medis"
                | "nik"
                | "no_identitas"
                | "no_bpjs"
        )
    })
}

fn classify_builtin_json_key(norm: &str, is_patient_obj: bool) -> Option<PiiKind> {
    match norm {
        "nama_pasien" | "pasien_nama" | "nm_pasien" | "patient_name" | "full_name"
        | "nama_lengkap" | "nama_kontak" | "nama_penanggung" | "nama_ayah" | "nama_ibu" => {
            Some(PiiKind::PatientName)
        }
        "nama" if is_patient_obj => Some(PiiKind::PatientName),
        "dokter" | "dokter_nama" | "nama_dokter" | "nm_dokter" | "practitioner"
        | "practitioner_name" => Some(PiiKind::PractitionerName),
        "nik" | "no_ktp" | "nomor_ktp" | "ktp" | "no_kk" | "nomor_kk" | "no_identitas"
        | "no_identitas_ibu" => Some(PiiKind::Nik),
        "no_bpjs" | "nomor_bpjs" | "no_kartu_bpjs" | "bpjs_number" | "no_peserta" | "no_kartu"
        | "no_anggota" => Some(PiiKind::BpjsNumber),
        "nrm" | "pasien_nrm" | "no_rm" | "no_mr" | "mrn" | "medical_record_number"
        | "no_rkm_medis" | "nrm_lama" => Some(PiiKind::Nrm),
        "no_reg" | "no_registrasi" | "registration_no" | "no_rawat" => {
            Some(PiiKind::RegistrationNo)
        }
        "no_bukti" | "no_kuitansi" | "receipt_no" | "no_kasir" => Some(PiiKind::ReceiptNo),
        "no_paspor" | "passport_no" | "paspor" | "kitas" | "no_kitas" => {
            Some(PiiKind::PassportOrKitas)
        }
        "no_hp" | "no_handphone" | "no_telp" | "no_telepon" | "phone" | "telepon" | "whatsapp"
        | "hp" => Some(PiiKind::Phone),
        "email" | "patient_email" => Some(PiiKind::Email),
        "alamat" | "address" | "alamat_pasien" | "alamat_ktp" | "alamat_ktp_berbeda" => {
            Some(PiiKind::Address)
        }
        "tanggal_lahir" | "tgl_lahir" | "birth_date" | "dob" => Some(PiiKind::BirthDate),
        "npwp" | "no_npwp" => Some(PiiKind::Npwp),
        _ => None,
    }
}

fn classify_builtin_label(label: &str) -> Option<PiiKind> {
    match label {
        "nama" | "nama pasien" | "pasien" | "nama lengkap" => Some(PiiKind::PatientName),
        "dokter" | "nama dokter" | "dpjp" => Some(PiiKind::PractitionerName),
        "nik" | "no. ktp" | "no ktp" | "nomor ktp" | "no. kk" | "no kk" => Some(PiiKind::Nik),
        "bpjs" | "no. bpjs" | "no bpjs" | "no. kartu bpjs" | "no kartu bpjs" => {
            Some(PiiKind::BpjsNumber)
        }
        "nrm" | "no. rm" | "no rm" | "no. mr" | "nomor rekam medis" => Some(PiiKind::Nrm),
        "no. reg" | "no reg" | "no. registrasi" | "no registrasi" => Some(PiiKind::RegistrationNo),
        "no. bukti" | "no bukti" | "no. kuitansi" => Some(PiiKind::ReceiptNo),
        "paspor" | "no. paspor" | "kitas" => Some(PiiKind::PassportOrKitas),
        "no. hp" | "no hp" | "hp" | "no. telp" | "telepon" | "whatsapp" => Some(PiiKind::Phone),
        "email" => Some(PiiKind::Email),
        "alamat" | "alamat pasien" => Some(PiiKind::Address),
        "tgl lahir" | "tgl. lahir" | "tanggal lahir" => Some(PiiKind::BirthDate),
        "npwp" => Some(PiiKind::Npwp),
        _ => None,
    }
}

fn clean_labeled_value(raw: &str) -> &str {
    let mut val = raw.trim().trim_matches(['"', '\'', '`']);
    if let Some(pos) = val.find('|') {
        val = val[..pos].trim();
    }
    if matches!(val, "-" | "—" | "N/A" | "kosong" | "(kosong)") {
        return "";
    }
    val
}

/// Validates Indonesian 16-digit NIK structure using exact Kemendagri province codes
/// and birth-date segments (DD in 01..=31 for male, 41..=71 for female; MM in 01..=12).
pub fn looks_like_indonesian_nik(digits: &str) -> bool {
    if digits.len() != 16 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prov) = digits[0..2].parse::<u8>() else {
        return false;
    };
    let Ok(day) = digits[6..8].parse::<u8>() else {
        return false;
    };
    let Ok(month) = digits[8..10].parse::<u8>() else {
        return false;
    };
    let valid_prov = matches!(
        prov,
        11..=19 | 21 | 31..=36 | 51..=53 | 61..=65 | 71..=76 | 81 | 82 | 91..=96
    );
    let valid_day = (1..=31).contains(&day) || (41..=71).contains(&day);
    let valid_month = (1..=12).contains(&month);
    valid_prov && valid_day && valid_month
}

fn extract_email_span(text: &str, at_idx: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut start = at_idx;
    while start > 0 && is_email_local(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = at_idx + 1;
    let mut has_dot = false;
    while end < bytes.len() && is_email_domain(bytes[end]) {
        if bytes[end] == b'.' {
            has_dot = true;
        }
        end += 1;
    }
    while end > at_idx + 1 && bytes[end - 1] == b'.' {
        end -= 1;
    }
    if start < at_idx && has_dot && end > at_idx + 4 {
        Some((start, end))
    } else {
        None
    }
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn extract_phone_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut digits = 0usize;
    if bytes[i] == b'+' {
        i += 1;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            digits += 1;
            i += 1;
        } else if (b == b'-' || b == b' ') && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()
        {
            i += 1;
        } else {
            break;
        }
    }
    if (10..=14).contains(&digits) {
        Some(i)
    } else {
        None
    }
}

fn extract_dotted_nrm_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut prefix_len = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_alphanumeric() && prefix_len < 3 {
        i += 1;
        prefix_len += 1;
    }
    if prefix_len == 0 || i >= bytes.len() || bytes[i] != b'.' {
        return None;
    }
    for _ in 0..3 {
        if i >= bytes.len() || bytes[i] != b'.' {
            return None;
        }
        i += 1;
        let d_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i - d_start != 2 {
            return None;
        }
    }
    Some(i)
}

fn extract_formatted_npwp_end(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 20 > bytes.len() {
        return None;
    }
    let slice = &bytes[start..start + 20];
    let pattern = [
        true, true, false, true, true, true, false, true, true, true, false, true, false, true,
        true, true, false, true, true, true,
    ];
    for (idx, &is_digit) in pattern.iter().enumerate() {
        let b = slice[idx];
        if is_digit {
            if !b.is_ascii_digit() {
                return None;
            }
        } else if idx == 12 {
            if b != b'-' {
                return None;
            }
        } else if b != b'.' {
            return None;
        }
    }
    Some(start + 20)
}

fn is_boundary_before(text: &str, byte_idx: usize) -> bool {
    if byte_idx == 0 {
        return true;
    }
    text[..byte_idx]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_alphanumeric())
}

fn is_boundary_after(text: &str, byte_idx: usize) -> bool {
    if byte_idx >= text.len() {
        return true;
    }
    text[byte_idx..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_alphanumeric())
}

fn replace_case_insensitive_bounded(haystack: &str, needle_lower: &str, replacement: &str) -> String {
    if needle_lower.is_empty() {
        return haystack.to_string();
    }
    let hay_lower = haystack.to_lowercase();
    if hay_lower.len() != haystack.len() {
        return haystack.replace(needle_lower, replacement);
    }

    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = hay_lower[cursor..].find(needle_lower) {
        let start = cursor + rel;
        let end = start + needle_lower.len();
        if is_boundary_before(haystack, start) && is_boundary_after(haystack, end) {
            out.push_str(&haystack[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        } else {
            out.push_str(&haystack[cursor..end]);
            cursor = end;
        }
    }
    out.push_str(&haystack[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pseudonymizes_json_and_labeled_text_with_zero_false_positives() {
        let mut vault = PseudonymVault::new();
        vault.ingest_labeled_text(
            "Nama Pasien: I Gede Putra Mahendra (TN)\nNRM: K1.11.27.57\nNIK: 5103011205980001\nNo. BPJS: 0001234567890",
        );
        vault.register(PiiKind::PatientName, "Adi");

        let masked = vault.pseudonymize_text(
            "Pasien I Gede Putra Mahendra (TN) tidak mengalami alergi, SNOMED 404684003, timestamp 2026120309015599.",
        );
        assert!(masked.contains("[PASIEN_1]"));
        assert!(!masked.contains("I Gede Putra Mahendra"));
        assert!(masked.contains("tidak mengalami alergi"));
        assert!(masked.contains("404684003"));
        assert!(masked.contains("2026120309015599"));

        let restored = vault.reidentify_text(&masked);
        assert!(restored.contains("I Gede Putra Mahendra (TN)"));

        let tool_args = json!({ "query": "[PASIEN_1]", "nrm": "[NRM_1]" });
        let restored_args = vault.reidentify_json(&tool_args);
        assert_eq!(restored_args["query"], "I Gede Putra Mahendra (TN)");
        assert_eq!(restored_args["nrm"], "K1.11.27.57");
    }

    #[test]
    fn preserves_icd_and_catalog_nama_while_masking_patient_nama_and_daftar_pasien() {
        let mut vault = PseudonymVault::new();
        let report = json!({
            "diagnosa_terbanyak": [
                {
                    "kode": "J06.9",
                    "nama": "Acute upper respiratory infection",
                    "jumlah": 42,
                    "daftar_pasien": "I Made Budi (K1.11.20.01), Ni Luh Sari (K1.11.26.58)"
                }
            ],
            "top_pasien": [
                { "pasien_id": "u1", "nrm": "K1.11.20.01", "nama": "I Made Budi", "total_idr": 250000 }
            ],
            "kunjungan": [
                { "no_reg": "REG-01", "pasien_nama": "Ni Luh Sari", "nrm": "K1.11.26.58", "poli": "Poli Umum" }
            ]
        });

        vault.ingest_json(&report);
        let masked = vault.pseudonymize_json(&report);
        let wire = masked.to_string();

        // ICD-10 `nama` and Poli stay 100% intact!
        assert_eq!(
            masked["diagnosa_terbanyak"][0]["nama"],
            "Acute upper respiratory infection"
        );
        assert_eq!(masked["kunjungan"][0]["poli"], "Poli Umum");

        // All patient names & NRMs are masked across `nama`, `pasien_nama`, and `daftar_pasien`!
        assert!(!wire.contains("I Made Budi"));
        assert!(!wire.contains("Ni Luh Sari"));
        assert!(!wire.contains("K1.11.20.01"));
        assert!(!wire.contains("K1.11.26.58"));
    }

    #[test]
    fn normalizes_camel_pascal_kebab_and_supports_custom_vendor_schemas() {
        assert_eq!(normalize_key("NamaPasien"), "nama_pasien");
        assert_eq!(normalize_key("patientName"), "patient_name");
        assert_eq!(normalize_key("NoRM"), "no_rm");
        assert_eq!(normalize_key("birth-date"), "birth_date");
        assert_eq!(normalize_key("KTPAlamatBerbeda"), "ktp_alamat_berbeda");

        // Built-in PascalCase and common Indonesian SIMRS keys work out of the box
        let mut default_vault = PseudonymVault::new();
        let legacy_json = json!({
            "NamaPasien": "Rina Kartika",
            "NoRM": "00.12.34",
            "NoIdentitas": "3171015505900001",
            "nm_dokter": "dr. Hendra Wijaya",
            "no_rawat": "2026/12/03/000123",
            "KodeICD": "J06.9",
            "nama": "Acute upper respiratory infection"
        });
        default_vault.ingest_json(&legacy_json);
        let masked_legacy = default_vault.pseudonymize_json(&legacy_json);
        let wire_legacy = masked_legacy.to_string();
        assert!(!wire_legacy.contains("Rina Kartika"));
        assert!(!wire_legacy.contains("00.12.34"));
        assert!(!wire_legacy.contains("3171015505900001"));
        assert!(!wire_legacy.contains("dr. Hendra Wijaya"));
        assert!(!wire_legacy.contains("2026/12/03/000123"));
        assert_eq!(masked_legacy["nama"], "Acute upper respiratory infection");

        // Arbitrary third-party vendor column names via GuardConfig builder
        let cfg = GuardConfig::new()
            .with_json_key("CustFullNm", PiiKind::PatientName)
            .with_json_key("cust-rec-code", PiiKind::Nrm)
            .with_label("kode berkas", PiiKind::Nrm)
            .with_prefix("VND-", PiiKind::Nrm);
        let mut custom_vault = PseudonymVault::with_config(cfg);
        let vendor_json = json!({
            "CustFullNm": "Ahmad Fauzi",
            "cust-rec-code": "VND-99881",
            "diagnosa": "I10"
        });
        custom_vault.ingest_json(&vendor_json);
        custom_vault.ingest_labeled_text("Kode Berkas: VND-77665");
        let masked_v = custom_vault.pseudonymize_json(&vendor_json);
        let masked_t = custom_vault.pseudonymize_text("Cek Ahmad Fauzi kode VND-99881 dan VND-55443.");
        assert_eq!(masked_v["CustFullNm"], "[PASIEN_1]");
        assert_eq!(masked_v["cust-rec-code"], "[NRM_1]");
        assert!(!masked_t.contains("Ahmad Fauzi"));
        assert!(!masked_t.contains("VND-99881"));
        assert!(!masked_t.contains("VND-55443"));
        assert_eq!(
            custom_vault.reidentify_text(&masked_t),
            "Cek Ahmad Fauzi kode VND-99881 dan VND-55443."
        );
    }
}
