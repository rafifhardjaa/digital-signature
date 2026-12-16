# Portal Verifikasi Dokumen & Sertifikat Digital (Mini-CA)

Web portal lokal untuk menandatangani dokumen digital dan memverifikasi keasliannya
menggunakan **Ed25519 + SHA-256** dengan Mini Certificate Authority (X.509) buatan sendiri.

Stack: Python 3.12+, `uv`, FastAPI, `cryptography`, Jinja2, `pytest`.

## Fitur (UC-01 s.d. UC-06)

| Kode | Fitur |
|---|---|
| UC-01 | Inisialisasi Root CA (Ed25519, self-signed) dan penerbitan sertifikat signer (private key terenkripsi PKCS#8) |
| UC-02 | Penandatanganan dokumen apa pun (PDF/TXT/gambar/biner) → file `.sig` JSON detached, dokumen asli tidak diubah |
| UC-03 | Verifikasi dokumen normal → status **VALID** (hijau) + hash SHA-256 + identitas signer |
| UC-04 | Deteksi manipulasi dokumen → status **TAMPERED** / **INVALID SIGNATURE** (merah) |
| UC-05 | Deteksi sertifikat palsu / bukan terbitan Root CA → status **UNTRUSTED SIGNER** |
| UC-06 | Passphrase salah, file `.sig` rusak/terpotong, sertifikat bukan PEM → HTTP 400/422 yang rapi, tanpa crash |

## Prasyarat

- Python 3.12+
- [`uv`](https://docs.astral.sh/uv/)

## Menjalankan

```bash
uv sync
uv run uvicorn src.api.main:app --reload
```

Buka `http://127.0.0.1:8000` di browser.

## Cara Pakai

1. **Setup CA** (`/setup`)
   - Klik **Buat Root CA**. Sistem membuat Root CA lokal:
     - `keys/ca_key.pem` (rahasia, tetap di server)
     - `certs/ca_cert.pem` (sertifikat publik Root CA)
   - Isi identitas signer (Common Name, Organization, Passphrase minimal 8 karakter),
     lalu klik **Terbitkan Sertifikat Signer**.
   - Unduh dan simpan `signer_key.pem` (rahasia, terenkripsi passphrase) dan
     `signer_cert.pem` (publik, untuk dibagikan ke verifier).
2. **Sign** (`/sign`)
   - Unggah dokumen + `signer_key.pem`, masukkan passphrase.
   - Sistem menampilkan hash SHA-256 dan tombol unduh file `.sig`.
   - Dokumen asli tidak diubah.
3. **Verifikasi** (`/verify`)
   - Unggah dokumen, file `.sig`, dan `signer_cert.pem`.
   - Sistem memakai `certs/ca_cert.pem` milik server sebagai root of trust.

### Arti status verifikasi

| Status | Arti |
|---|---|
| **VALID** | Sertifikat sah terbitan Root CA, dokumen tidak berubah, tanda tangan cocok |
| **TAMPERED** | Hash dokumen berbeda dari yang tercatat di `.sig` (dokumen diubah setelah ditandatangani) |
| **INVALID SIGNATURE** | Hash cocok tetapi tanda tangan tidak valid (mis. hash di `.sig` dipalsukan) |
| **UNTRUSTED SIGNER** | Sertifikat bukan terbitan Root CA sistem, belum berlaku, atau sudah kedaluwarsa |

## Pengujian

```bash
uv run pytest
```

Test mencakup `crypto_core`, `engine`, dan endpoint API (`tests/test_api.py`).

## Struktur Proyek

```text
digital-signature/
├── AGENT.md
├── README.md
├── pyproject.toml
├── uv.lock
├── .gitignore
├── keys/                  # Lokal (git-ignored): ca_key.pem, signer_key.pem
├── certs/                 # Lokal (git-ignored): ca_cert.pem, signer_cert.pem
├── src/
│   ├── crypto_core/       # Keygen Ed25519, PKCS#8 encryption, Mini-CA X.509
│   ├── engine/            # SHA-256 hashing, detached signer, verifier & chain check
│   └── api/               # FastAPI routes, Jinja2 templates, static CSS
└── tests/                 # Pytest UC-01 s.d. UC-06
```

## Catatan Keamanan & Batasan

- `keys/`, `certs/`, `*.pem`, `*.key`, dan `*.sig` sudah di-ignore oleh `.gitignore`.
  Jangan pernah commit private key.
- Semua upload diproses di memori dan tidak disimpan ke disk. Batas ukuran upload
  default **20 MB per file**.
- `signer_key.pem` dienkripsi dengan `BestAvailableEncryption` (PKCS#8) dan hanya
  didekripsi di memori saat signing.
- `ca_key.pem` disimpan tanpa passphrase di server sesuai spesifikasi Mini-CA lokal.
- `sha256_hash`, `algorithm`, dan `timestamp` pada `.sig` divalidasi formatnya.
  Tanda tangan Ed25519 hanya mengikat hash dokumen; `timestamp` bersifat metadata.
- Di luar ruang lingkup: database, login user/OAuth, email, CRL/OCSP, multi-CA.
