import streamlit as st
import math
import time
import json

# ============================================================
#  MODUL RSA — Logika Inti
# ============================================================

def is_prime(n: int) -> bool:
    """Mengecek apakah bilangan n adalah prima."""
    if n < 2:
        return False
    if n < 4:
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def gcd(a: int, b: int) -> int:
    """Menghitung GCD dengan algoritma Euclidean."""
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int):
    """Extended Euclidean Algorithm → (gcd, x, y)."""
    if a == 0:
        return b, 0, 1
    g, x1, y1 = extended_gcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def mod_inverse(e: int, phi: int) -> int:
    """Menghitung d sehingga (e × d) ≡ 1 (mod phi)."""
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError("Modular inverse tidak ditemukan!")
    return x % phi


def find_e(phi: int) -> int:
    """Mencari nilai e terkecil yang relatif prima terhadap φ(n)."""
    # Prioritaskan nilai e yang umum digunakan
    common_e = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 65537]
    for candidate in common_e:
        if candidate < phi and gcd(candidate, phi) == 1:
            return candidate
    # Fallback: cari secara brute-force
    for candidate in range(2, phi):
        if gcd(candidate, phi) == 1:
            return candidate
    raise ValueError("Tidak dapat menemukan nilai e yang valid!")


def generate_keys(p: int, q: int):
    """
    Membangkitkan pasangan kunci RSA.
    Returns: dict berisi semua parameter kunci.
    """
    if not is_prime(p):
        raise ValueError(f"{p} bukan bilangan prima!")
    if not is_prime(q):
        raise ValueError(f"{q} bukan bilangan prima!")
    if p == q:
        raise ValueError("p dan q harus berbeda!")

    n = p * q
    phi_n = (p - 1) * (q - 1)
    e = find_e(phi_n)
    d = mod_inverse(e, phi_n)

    return {
        "p": p,
        "q": q,
        "n": n,
        "phi_n": phi_n,
        "e": e,
        "d": d,
        "public_key": (e, n),
        "private_key": (d, n),
    }


def encrypt_text(plaintext: str, e: int, n: int) -> list[int]:
    """Enkripsi teks → list ciphertext (per karakter ASCII)."""
    ciphertext = []
    for char in plaintext:
        m = ord(char)
        if m >= n:
            raise ValueError(
                f"Karakter '{char}' (ASCII {m}) ≥ n ({n}). "
                f"Gunakan bilangan prima yang lebih besar!"
            )
        c = pow(m, e, n)
        ciphertext.append(c)
    return ciphertext


def decrypt_text(ciphertext: list[int], d: int, n: int) -> str:
    """Dekripsi list ciphertext → plaintext."""
    plaintext_chars = []
    for c in ciphertext:
        m = pow(c, d, n)
        plaintext_chars.append(chr(m))
    return "".join(plaintext_chars)


# ============================================================
#  DATA UJI — 10 Studi Kasus Data Akademik
# ============================================================

TEST_DATA = [
    {"no": 1,  "label": "Nama Mahasiswa",       "plaintext": "Putu Dena"},
    {"no": 2,  "label": "NIM",                   "plaintext": "2108561042"},
    {"no": 3,  "label": "Mata Kuliah",           "plaintext": "Kriptoanalisis"},
    {"no": 4,  "label": "Nilai Akhir",           "plaintext": "A"},
    {"no": 5,  "label": "IPK",                   "plaintext": "3.85"},
    {"no": 6,  "label": "Jurusan",               "plaintext": "Informatika"},
    {"no": 7,  "label": "Dosen Pengampu",        "plaintext": "Cokorda Rai"},
    {"no": 8,  "label": "Kelas",                 "plaintext": "Kripto-A"},
    {"no": 9,  "label": "Status Akademik",       "plaintext": "AKTIF"},
    {"no": 10, "label": "Catatan Rahasia",       "plaintext": "Lulus Cum Laude"},
]


# ============================================================
#  KONFIGURASI STREAMLIT
# ============================================================

st.set_page_config(
    page_title="RSA — Pengamanan Data Akademik",
    page_icon="🔐",
    layout="wide",
)

# Custom CSS
st.markdown("""
<style>
    .main-title {
        text-align: center;
        padding: 0.5rem 0 0.2rem 0;
    }
    .subtitle {
        text-align: center;
        color: #888;
        font-size: 1rem;
        margin-bottom: 1.5rem;
    }
    .key-box {
        background: #0e1117;
        border: 1px solid #333;
        border-radius: 8px;
        padding: 1rem 1.2rem;
        font-family: monospace;
        margin-bottom: 0.5rem;
    }
    .success-box {
        background: #0a2e0a;
        border: 1px solid #2d6a2d;
        border-radius: 8px;
        padding: 1rem 1.2rem;
        margin-top: 0.5rem;
    }
    .fail-box {
        background: #2e0a0a;
        border: 1px solid #6a2d2d;
        border-radius: 8px;
        padding: 1rem 1.2rem;
        margin-top: 0.5rem;
    }
    .step-header {
        border-left: 4px solid #4A9EFF;
        padding-left: 12px;
        margin: 1rem 0 0.5rem 0;
    }
</style>
""", unsafe_allow_html=True)


# ============================================================
#  SIDEBAR — Pembangkitan Kunci
# ============================================================

with st.sidebar:
    st.header("⚙️ Parameter Kunci RSA")

    st.markdown("**Pilih dua bilangan prima (p dan q):**")

    col_p, col_q = st.columns(2)
    with col_p:
        p = st.number_input("Nilai p", min_value=2, value=61, step=1)
    with col_q:
        q = st.number_input("Nilai q", min_value=2, value=53, step=1)

    # Validasi
    p_valid = is_prime(p)
    q_valid = is_prime(q)
    pq_diff = p != q

    if not p_valid:
        st.error(f"⚠️ {p} bukan bilangan prima!")
    if not q_valid:
        st.error(f"⚠️ {q} bukan bilangan prima!")
    if not pq_diff:
        st.error("⚠️ p dan q harus berbeda!")

    keys_valid = p_valid and q_valid and pq_diff

    if keys_valid:
        keys = generate_keys(p, q)

        st.divider()
        st.markdown("**Hasil Pembangkitan Kunci:**")
        st.code(
            f"n     = p × q     = {keys['n']}\n"
            f"φ(n)  = (p-1)(q-1) = {keys['phi_n']}\n"
            f"e     = {keys['e']}\n"
            f"d     = {keys['d']}",
            language=None,
        )

        st.success(f"🔑 Publik : (e, n) = ({keys['e']}, {keys['n']})")
        st.info(f"🔐 Privat : (d, n) = ({keys['d']}, {keys['n']})")

        st.divider()
        st.caption(
            f"Verifikasi: (e × d) mod φ(n) = "
            f"({keys['e']} × {keys['d']}) mod {keys['phi_n']} = "
            f"{(keys['e'] * keys['d']) % keys['phi_n']}"
        )


# ============================================================
#  HALAMAN UTAMA
# ============================================================

st.markdown('<h1 class="main-title">🔐 Pengamanan Data Akademik dengan RSA</h1>', unsafe_allow_html=True)
st.markdown('<p class="subtitle">UAS Kriptoanalisis — Implementasi Algoritma RSA</p>', unsafe_allow_html=True)

if not keys_valid:
    st.warning("⚠️ Perbaiki parameter p dan q di sidebar terlebih dahulu.")
    st.stop()

# Tabs utama
tab_encrypt, tab_test, tab_algorithm, tab_analysis = st.tabs([
    "🔒 Enkripsi & Dekripsi",
    "🧪 Pengujian 10 Data",
    "📘 Kajian Algoritma",
    "📊 Analisis",
])


# ============================================================
#  TAB 1 — Enkripsi & Dekripsi Interaktif
# ============================================================

with tab_encrypt:
    st.markdown('<div class="step-header"><h3>Enkripsi dan Dekripsi Data</h3></div>', unsafe_allow_html=True)

    input_method = st.radio(
        "Metode Input",
        ["Ketik Teks", "Unggah File (.txt)"],
        horizontal=True,
    )

    plaintext_input = ""

    if input_method == "Ketik Teks":
        plaintext_input = st.text_area(
            "Masukkan plaintext:",
            value="Putu Dena - 2108561042 - Nilai: A",
            height=100,
            placeholder="Ketik pesan yang ingin dienkripsi...",
        )
    else:
        uploaded_file = st.file_uploader("Pilih file .txt", type=["txt"])
        if uploaded_file is not None:
            plaintext_input = uploaded_file.read().decode("utf-8")
            st.text_area("Isi file:", value=plaintext_input, height=100, disabled=True)

    if plaintext_input and st.button("🔒 Jalankan Enkripsi & Dekripsi", type="primary", width='stretch'):
        try:
            # --- Enkripsi ---
            st.markdown("---")
            st.subheader("Proses Enkripsi")
            st.caption(f"Rumus: c = m^e mod n | e = {keys['e']}, n = {keys['n']}")

            ciphertext = encrypt_text(plaintext_input, keys["e"], keys["n"])

            # Tampilkan konversi per karakter (max 30 karakter pertama)
            preview_len = min(len(plaintext_input), 30)
            detail_data = []
            for i in range(preview_len):
                char = plaintext_input[i]
                ascii_val = ord(char)
                cipher_val = ciphertext[i]
                detail_data.append({
                    "Karakter": repr(char),
                    "ASCII (m)": ascii_val,
                    f"m^{keys['e']} mod {keys['n']}": f"{ascii_val}^{keys['e']} mod {keys['n']}",
                    "Ciphertext (c)": cipher_val,
                    "Ciphertext HEX (c)": hex(cipher_val),
                })
            st.dataframe(detail_data, width='stretch', hide_index=True)

            if len(plaintext_input) > 30:
                st.caption(f"... ditampilkan 30 dari {len(plaintext_input)} karakter")

            st.markdown("**Ciphertext (seluruh angka):**")
            cipher_str = ", ".join(map(str, ciphertext))
            st.code(cipher_str, language=None)

            st.markdown("**Ciphertext HEX:**")
            cipher_str_hex = " ".join(hex(c) for c in ciphertext)
            st.code(cipher_str_hex, language=None)

            # --- Dekripsi ---
            st.markdown("---")
            st.subheader("Proses Dekripsi")
            st.caption(f"Rumus: m = c^d mod n | d = {keys['d']}, n = {keys['n']}")

            decrypted = decrypt_text(ciphertext, keys["d"], keys["n"])

            st.markdown("**Hasil Dekripsi:**")
            st.code(decrypted, language=None)

            # --- Verifikasi ---
            st.markdown("---")
            if plaintext_input == decrypted:
                st.markdown(
                    '<div class="success-box">✅ <strong>BERHASIL</strong> — '
                    'Plaintext awal dan hasil dekripsi identik.</div>',
                    unsafe_allow_html=True,
                )
            else:
                st.markdown(
                    '<div class="fail-box">❌ <strong>GAGAL</strong> — '
                    'Hasil dekripsi tidak sesuai!</div>',
                    unsafe_allow_html=True,
                )

        except ValueError as ve:
            st.error(f"Error: {ve}")


# ============================================================
#  TAB 2 — Pengujian 10 Data
# ============================================================

with tab_test:
    st.markdown('<div class="step-header"><h3>Pengujian dengan 10 Data Akademik</h3></div>', unsafe_allow_html=True)
    st.caption(
        f"Kunci Publik: (e={keys['e']}, n={keys['n']}) | "
        f"Kunci Privat: (d={keys['d']}, n={keys['n']})"
    )

    if st.button("▶️ Jalankan Seluruh Pengujian", type="primary", width='stretch'):
        results = []
        all_success = True

        progress = st.progress(0, text="Memulai pengujian...")

        for i, test in enumerate(TEST_DATA):
            progress.progress(
                (i + 1) / len(TEST_DATA),
                text=f"Menguji data {i + 1}/{len(TEST_DATA)}: {test['label']}",
            )

            try:
                ct = encrypt_text(test["plaintext"], keys["e"], keys["n"])
                dt = decrypt_text(ct, keys["d"], keys["n"])
                status = "✅ Berhasil" if dt == test["plaintext"] else "❌ Gagal"
                if dt != test["plaintext"]:
                    all_success = False
                results.append({
                    "No": test["no"],
                    "Data Uji": test["label"],
                    "Plaintext": test["plaintext"],
                    "Ciphertext": str(ct),
                    "Hasil Dekripsi": dt,
                    "Status": status,
                })
            except Exception as ex:
                all_success = False
                results.append({
                    "No": test["no"],
                    "Data Uji": test["label"],
                    "Plaintext": test["plaintext"],
                    "Ciphertext": f"ERROR: {ex}",
                    "Hasil Dekripsi": "-",
                    "Status": "❌ Error",
                })

            time.sleep(0.15)  # animasi progress

        progress.empty()

        # Tabel hasil
        st.dataframe(results, width='stretch', hide_index=True)

        # Ringkasan
        success_count = sum(1 for r in results if "Berhasil" in r["Status"])
        fail_count = len(results) - success_count

        st.markdown("---")
        col1, col2, col3 = st.columns(3)
        col1.metric("Total Pengujian", len(results))
        col2.metric("Berhasil", success_count)
        col3.metric("Gagal", fail_count)

        if all_success:
            st.success(
                "🎉 Seluruh 10 data uji berhasil dienkripsi dan didekripsi "
                "dengan benar. Algoritma RSA berfungsi sesuai harapan."
            )
        else:
            st.warning("⚠️ Terdapat data uji yang gagal. Periksa parameter kunci.")

        # Analisis pengujian
        st.markdown("---")
        st.subheader("Analisis Hasil Pengujian")
        st.markdown(f"""
- **Apakah proses enkripsi berhasil?**
  Ya, seluruh {success_count} dari {len(results)} data berhasil dienkripsi
  menjadi ciphertext berupa deretan angka yang tidak dapat dibaca.

- **Apakah hasil dekripsi sesuai plaintext awal?**
  {"Ya, seluruh hasil dekripsi identik dengan plaintext awal." if all_success
   else "Terdapat beberapa data yang gagal didekripsi."}

- **Kendala yang ditemukan:**
  Karena menggunakan bilangan prima kecil (p={keys['p']}, q={keys['q']}),
  nilai n={keys['n']} membatasi karakter yang dapat dienkripsi (ASCII harus < n).
  Enkripsi per karakter juga menyebabkan karakter yang sama menghasilkan
  ciphertext yang sama (rentan analisis frekuensi).
""")


# ============================================================
#  TAB 3 — Kajian Algoritma
# ============================================================

with tab_algorithm:
    st.markdown('<div class="step-header"><h3>Kajian Algoritma RSA</h3></div>', unsafe_allow_html=True)

    st.subheader("Konsep Dasar")
    st.markdown("""
RSA (Rivest-Shamir-Adleman) adalah algoritma kriptografi asimetris yang
dipublikasikan pada tahun 1977. Keamanannya bergantung pada sulitnya
melakukan faktorisasi bilangan bulat besar menjadi faktor-faktor primanya.

RSA menggunakan **dua kunci berbeda**: kunci publik untuk enkripsi
dan kunci privat untuk dekripsi.
""")

    st.subheader("Cara Kerja Algoritma")

    st.markdown("**1. Pembangkitan Kunci**")
    st.markdown("""
1. Pilih dua bilangan prima berbeda: **p** dan **q**
2. Hitung **n = p × q** (modulus)
3. Hitung **φ(n) = (p − 1)(q − 1)** (fungsi totien Euler)
4. Pilih **e** (kunci publik) yang relatif prima terhadap φ(n)
5. Hitung **d** (kunci privat) sebagai invers modular: **e × d ≡ 1 (mod φ(n))**
""")

    st.markdown("**2. Enkripsi**")
    st.latex(r"c = m^e \mod n")
    st.caption("di mana m = plaintext (angka), c = ciphertext, (e, n) = kunci publik")

    st.markdown("**3. Dekripsi**")
    st.latex(r"m = c^d \mod n")
    st.caption("di mana c = ciphertext, m = plaintext, (d, n) = kunci privat")

    st.subheader("Diagram Alur Proses")
    st.markdown("""
```
┌─────────────────────────────────────────────────────────┐
│                  PEMBANGKITAN KUNCI                     │
│                                                         │
│   Pilih p, q (prima)                                    │
│        │                                                │
│        ▼                                                │
│   Hitung n = p × q                                      │
│   Hitung φ(n) = (p-1)(q-1)                              │
│        │                                                │
│        ▼                                                │
│   Pilih e : GCD(e, φ(n)) = 1                            │
│   Hitung d : e × d ≡ 1 (mod φ(n))                       │
│        │                                                │
│        ├──────────────────┐                             │
│        ▼                  ▼                             │
│   Kunci Publik       Kunci Privat                       │
│     (e, n)             (d, n)                           │
└────────┬──────────────────┬─────────────────────────────┘
         │                  │
         ▼                  ▼
┌────────────────┐  ┌────────────────┐
│   ENKRIPSI     │  │   DEKRIPSI     │
│                │  │                │
│ Plaintext → m  │  │ Ciphertext → c │
│ c = m^e mod n  │  │ m = c^d mod n  │
│ Output: c      │  │ Output: m → chr│
└────────────────┘  └────────────────┘
```
""")

    st.subheader("Contoh Perhitungan Manual")
    st.markdown(f"""
Menggunakan parameter saat ini:

| Parameter | Nilai |
|-----------|-------|
| p | {keys['p']} |
| q | {keys['q']} |
| n = p × q | {keys['n']} |
| φ(n) = (p-1)(q-1) | {keys['phi_n']} |
| e | {keys['e']} |
| d | {keys['d']} |

**Contoh — Enkripsi huruf 'A' (ASCII 65):**
- c = 65^{keys['e']} mod {keys['n']} = {pow(65, keys['e'], keys['n'])}

**Dekripsi:**
- m = {pow(65, keys['e'], keys['n'])}^{keys['d']} mod {keys['n']} = {pow(pow(65, keys['e'], keys['n']), keys['d'], keys['n'])} → '{chr(pow(pow(65, keys["e"], keys["n"]), keys["d"], keys["n"]))}'
""")


# ============================================================
#  TAB 4 — Analisis Keamanan
# ============================================================

with tab_analysis:
    st.markdown('<div class="step-header"><h3>Analisis Keamanan RSA</h3></div>', unsafe_allow_html=True)

    st.subheader("Keunggulan Algoritma RSA")
    st.markdown("""
- **Keamanan tinggi** — Berbasis problem faktorisasi bilangan bulat besar
  yang belum ditemukan solusi efisiennya secara klasik.
- **Kriptografi asimetris** — Kunci publik dapat didistribusikan secara terbuka
  tanpa membahayakan kunci privat.
- **Autentikasi & tanda tangan digital** — RSA juga dapat digunakan untuk
  digital signature, bukan hanya enkripsi.
- **Standar industri** — Digunakan secara luas dalam TLS/SSL, SSH, PGP,
  dan berbagai protokol keamanan.
""")

    st.subheader("Keterbatasan Algoritma RSA")
    st.markdown("""
- **Lambat untuk data besar** — Operasi modular exponentiation
  memakan waktu komputasi jauh lebih besar dibanding algoritma simetris.
- **Ukuran ciphertext besar** — Ciphertext RSA berukuran sama dengan
  modulus n, sehingga terjadi ekspansi data.
- **Rentan terhadap komputasi kuantum** — Algoritma Shor dapat
  memfaktorkan bilangan besar secara efisien pada komputer kuantum.
- **Implementasi rawan** — Tanpa padding (OAEP), textbook RSA rentan
  terhadap berbagai serangan (chosen-ciphertext, timing, dll).
""")

    st.subheader("Kesesuaian terhadap Studi Kasus")
    st.markdown("""
Untuk pengamanan data akademik, RSA **cocok digunakan pada level konsep**
karena data akademik umumnya berupa teks pendek (nama, NIM, nilai) yang
tidak terlalu besar. Namun untuk sistem produksi disarankan menggunakan
**hybrid encryption**: RSA untuk mengenkripsi kunci simetris (seperti AES),
dan AES untuk mengenkripsi data sebenarnya.
""")

    st.subheader("Kemudahan Implementasi")
    st.markdown("""
RSA relatif **mudah diimplementasikan dari nol** menggunakan Python karena:
- Python mendukung big integer secara native.
- Fungsi `pow(base, exp, mod)` sangat efisien untuk modular exponentiation.
- Konsep matematika (GCD, Extended Euclidean, modular inverse) cukup
  sederhana untuk diimplementasikan tanpa library eksternal.

Tantangan utama terletak pada pemilihan bilangan prima yang aman
dan implementasi padding scheme yang benar.
""")

    st.subheader("Perbandingan dengan Algoritma Lain")
    comparison = [
        {"Aspek": "Tipe", "RSA": "Asimetris", "AES": "Simetris", "ECC": "Asimetris"},
        {"Aspek": "Kecepatan", "RSA": "Lambat", "AES": "Sangat cepat", "ECC": "Sedang"},
        {"Aspek": "Ukuran Kunci", "RSA": "2048-4096 bit", "AES": "128-256 bit", "ECC": "256-384 bit"},
        {"Aspek": "Keamanan Kuantum", "RSA": "Rentan", "AES": "Relatif aman", "ECC": "Rentan"},
        {"Aspek": "Use Case Utama", "RSA": "Key exchange, signature", "AES": "Enkripsi data", "ECC": "Mobile, IoT"},
    ]
    st.dataframe(comparison, width='stretch', hide_index=True)


# ============================================================
#  FOOTER
# ============================================================

st.markdown("---")
st.caption(
    "UAS Kriptoanalisis — Implementasi RSA untuk Pengamanan Data Akademik | "
    "Universitas Udayana"
)