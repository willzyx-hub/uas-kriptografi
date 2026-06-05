# Website Simulasi Algoritma GOST / Magma

Website statis untuk simulasi tahapan enkripsi dan dekripsi algoritma GOST/Magma.

## Fitur

- Menu Enkripsi dan Menu Dekripsi dipisah.
- Input plaintext dan kunci memakai karakter alfabet A-Z/a-z dan spasi.
- Kunci alfabet diubah menjadi SHA-256 agar menjadi kunci 256-bit.
- Plaintext diproses dalam blok 64-bit menggunakan padding PKCS#7.
- Menampilkan 8 subkunci dasar dan 32 round key.
- Menampilkan simulasi 32 ronde untuk setiap blok:
  - kiri/kanan sebelum ronde,
  - penjumlahan modulo 2^32,
  - S-box,
  - rotasi kiri 11 bit,
  - XOR,
  - state akhir ronde.
- Ada self-test berdasarkan test vector RFC 8891.

## Cara menjalankan

1. Ekstrak file ZIP.
2. Buka `index.html` di browser modern.
3. Masukkan plaintext alfabet dan kunci pada Menu Enkripsi.
4. Copy ciphertext hex ke Menu Dekripsi dan pakai kunci yang sama.

## Catatan

Mode yang digunakan adalah ECB untuk pembelajaran karena mudah dilihat per blok. Jangan gunakan implementasi edukasi ini untuk keamanan nyata.
