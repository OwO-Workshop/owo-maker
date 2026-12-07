//! Pure-Rust deterministic RFC 4122 UUIDv5 (SHA-1) and KiCad instance path helpers.

/// Standard RFC 4122 URL namespace UUID (`6ba7b811-9dad-11d1-80b4-00c04fd430c8`).
pub const NAMESPACE_URL: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

/// Standard RFC 4122 DNS namespace UUID (`6ba7b810-9dad-11d1-80b4-00c04fd430c8`).
pub const NAMESPACE_DNS: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

/// Standard RFC 4122 OID namespace UUID (`6ba7b812-9dad-11d1-80b4-00c04fd430c8`).
pub const NAMESPACE_OID: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x12, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

/// Computes the 20-byte FIPS 180-4 SHA-1 digest of `data` for RFC 4122 UUIDv5 derivation.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut schedule = [0u32; 80];
        for (idx, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            schedule[idx] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            schedule[i] = (schedule[i - 3] ^ schedule[i - 8] ^ schedule[i - 14] ^ schedule[i - 16])
                .rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &word) in schedule.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };

            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Formats 16 raw UUID bytes as a lowercase hyphenated RFC 4122 string.
fn format_uuid_bytes(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// Generates a lowercase hyphenated RFC 4122 UUIDv5 from `namespace` and `name`.
#[must_use]
pub fn uuid_v5(namespace: &[u8; 16], name: &str) -> String {
    let mut input = Vec::with_capacity(16 + name.len());
    input.extend_from_slice(namespace);
    input.extend_from_slice(name.as_bytes());

    let digest = sha1_digest(&input);
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest[0..16]);

    // RFC 4122 §4.3: set version to 5 and variant to RFC 4122 (10xx).
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;

    format_uuid_bytes(&uuid)
}

/// Generates a deterministic OwO KiCad 10 UUIDv5 seeded under `owo-hardware:kicad10:<seed>`.
#[must_use]
pub fn owo_kicad_uuid(seed: &str) -> String {
    let qualified = format!("owo-hardware:kicad10:{seed}");
    uuid_v5(&NAMESPACE_URL, &qualified)
}

/// Builds a KiCad 10 footprint/symbol instance path (`/<root_sheet_uuid>/<instance_uuid>`).
#[must_use]
pub fn sheet_instance_path(root_sheet_uuid: &str, instance_uuid: &str) -> String {
    hierarchical_path(&[root_sheet_uuid, instance_uuid])
}

/// Builds a hierarchical KiCad 10 sheet path from ordered UUID segments (`/<seg0>/<seg1>/...`).
#[must_use]
pub fn hierarchical_path(segments: &[&str]) -> String {
    let mut path = String::new();
    for segment in segments {
        let trimmed = segment.trim_matches('/');
        if !trimmed.is_empty() {
            path.push('/');
            path.push_str(trimmed);
        }
    }
    if path.is_empty() {
        "/".to_owned()
    } else {
        path
    }
}
