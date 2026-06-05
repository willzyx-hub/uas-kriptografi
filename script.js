'use strict';

const SBOX = [
  [12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1],
  [6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15],
  [11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0],
  [12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11],
  [7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12],
  [5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0],
  [8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7],
  [1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2]
];

const ALPHA_RE = /^[A-Za-z ]+$/;
let lastCipherHex = '';

const $ = (selector) => document.querySelector(selector);

function toHex32(value) {
  return (value >>> 0).toString(16).padStart(8, '0');
}

function bytesToHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, '').toLowerCase();
  if (!/^[0-9a-f]*$/.test(clean)) throw new Error('Ciphertext harus berupa karakter hex 0-9 dan A-F.');
  if (clean.length === 0) throw new Error('Ciphertext hex tidak boleh kosong.');
  if (clean.length % 2 !== 0) throw new Error('Panjang hex harus genap.');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return bytes;
}

function bytesToBase64(bytes) {
  let binary = '';
  bytes.forEach(byte => binary += String.fromCharCode(byte));
  return btoa(binary);
}

function readUint32BE(bytes, offset) {
  return (((bytes[offset] << 24) >>> 0) |
    (bytes[offset + 1] << 16) |
    (bytes[offset + 2] << 8) |
    bytes[offset + 3]) >>> 0;
}

function writeUint32BE(value, out, offset) {
  out[offset] = (value >>> 24) & 0xff;
  out[offset + 1] = (value >>> 16) & 0xff;
  out[offset + 2] = (value >>> 8) & 0xff;
  out[offset + 3] = value & 0xff;
}

function substitute32(value) {
  let out = 0;
  for (let i = 0; i < 8; i++) {
    const nibble = (value >>> (4 * i)) & 0x0f;
    out |= SBOX[i][nibble] << (4 * i);
  }
  return out >>> 0;
}

function rotateLeft11(value) {
  return (((value << 11) >>> 0) | (value >>> 21)) >>> 0;
}

function roundFunction(right32, key32) {
  const addition = (right32 + key32) >>> 0;
  const substituted = substitute32(addition);
  const rotated = rotateLeft11(substituted);
  return { addition, substituted, rotated };
}

function deriveRoundKeysFromRawKeyBytes(keyBytes) {
  if (keyBytes.length !== 32) throw new Error('Kunci internal harus 32 byte.');
  const baseKeys = [];
  for (let i = 0; i < 8; i++) {
    baseKeys.push(readUint32BE(keyBytes, i * 4));
  }
  const roundKeys = [
    ...baseKeys,
    ...baseKeys,
    ...baseKeys,
    ...[...baseKeys].reverse()
  ];
  return { baseKeys, roundKeys };
}


function sha256ByteArray(messageBytes) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  const bitLength = messageBytes.length * 8;
  const paddedLength = (((messageBytes.length + 9 + 63) >> 6) << 6);
  const padded = new Uint8Array(paddedLength);
  padded.set(messageBytes);
  padded[messageBytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const high = Math.floor(bitLength / 0x100000000);
  const low = bitLength >>> 0;
  view.setUint32(paddedLength - 8, high, false);
  view.setUint32(paddedLength - 4, low, false);

  const w = new Uint32Array(64);
  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const digest = new Uint8Array(32);
  const digestView = new DataView(digest.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((word, index) => {
    digestView.setUint32(index * 4, word, false);
  });
  return digest;
}

async function sha256Bytes(text) {
  return sha256ByteArray(new TextEncoder().encode(text));
}

function pkcs7Pad(bytes, blockSize = 8) {
  const padLength = blockSize - (bytes.length % blockSize || blockSize);
  const finalPadLength = padLength === 0 ? blockSize : padLength;
  const out = new Uint8Array(bytes.length + finalPadLength);
  out.set(bytes);
  out.fill(finalPadLength, bytes.length);
  return { padded: out, padLength: finalPadLength };
}

function pkcs7Unpad(bytes, blockSize = 8) {
  if (bytes.length === 0 || bytes.length % blockSize !== 0) {
    throw new Error('Data hasil dekripsi tidak valid: panjang bukan kelipatan blok.');
  }
  const padLength = bytes[bytes.length - 1];
  if (padLength < 1 || padLength > blockSize) {
    throw new Error('Padding tidak valid. Kemungkinan kunci salah atau ciphertext rusak.');
  }
  for (let i = bytes.length - padLength; i < bytes.length; i++) {
    if (bytes[i] !== padLength) {
      throw new Error('Padding tidak valid. Kemungkinan kunci salah atau ciphertext rusak.');
    }
  }
  return { unpadded: bytes.slice(0, bytes.length - padLength), padLength };
}

function cryptBlock(block8, keyOrder, blockIndex, mode) {
  let left = readUint32BE(block8, 0);
  let right = readUint32BE(block8, 4);
  const initialLeft = left;
  const initialRight = right;
  const rows = [];

  for (let i = 0; i < 31; i++) {
    const beforeLeft = left;
    const beforeRight = right;
    const key = keyOrder[i];
    const f = roundFunction(beforeRight, key.value);
    const newRight = (f.rotated ^ beforeLeft) >>> 0;
    left = beforeRight;
    right = newRight;
    rows.push({
      blockIndex,
      mode,
      round: i + 1,
      keyIndex: key.indexLabel,
      key: key.value,
      beforeLeft,
      beforeRight,
      addition: f.addition,
      substituted: f.substituted,
      rotated: f.rotated,
      xorResult: newRight,
      afterLeft: left,
      afterRight: right,
      swap: 'Ya'
    });
  }

  const beforeLeft = left;
  const beforeRight = right;
  const finalKey = keyOrder[31];
  const f = roundFunction(beforeRight, finalKey.value);
  const finalLeft = (f.rotated ^ beforeLeft) >>> 0;
  const finalRight = beforeRight;
  left = finalLeft;
  right = finalRight;
  rows.push({
    blockIndex,
    mode,
    round: 32,
    keyIndex: finalKey.indexLabel,
    key: finalKey.value,
    beforeLeft,
    beforeRight,
    addition: f.addition,
    substituted: f.substituted,
    rotated: f.rotated,
    xorResult: finalLeft,
    afterLeft: left,
    afterRight: right,
    swap: 'Tidak, transformasi akhir'
  });

  const out = new Uint8Array(8);
  writeUint32BE(left, out, 0);
  writeUint32BE(right, out, 4);
  return { out, rows, initialLeft, initialRight, finalLeft: left, finalRight: right };
}

function labelRoundKeys(roundKeys) {
  return roundKeys.map((value, index) => ({
    value,
    indexLabel: `K${index + 1}`
  }));
}

function cleanAndValidateText(text, label) {
  const cleaned = text.trim();
  if (!cleaned) throw new Error(`${label} tidak boleh kosong.`);
  if (!ALPHA_RE.test(cleaned)) {
    throw new Error(`${label} hanya boleh berisi huruf alfabet A-Z/a-z dan spasi.`);
  }
  return cleaned;
}

function chunkBytes(bytes, size = 8) {
  const chunks = [];
  for (let i = 0; i < bytes.length; i += size) {
    chunks.push(bytes.slice(i, i + size));
  }
  return chunks;
}

async function encryptText(plaintext, keyText) {
  const plainBytes = new TextEncoder().encode(plaintext);
  const { padded, padLength } = pkcs7Pad(plainBytes);
  const keyBytes = await sha256Bytes(keyText);
  const { baseKeys, roundKeys } = deriveRoundKeysFromRawKeyBytes(keyBytes);
  const keyOrder = labelRoundKeys(roundKeys);
  const blocks = chunkBytes(padded);
  const cipher = new Uint8Array(padded.length);
  const blockResults = [];

  blocks.forEach((block, index) => {
    const result = cryptBlock(block, keyOrder, index + 1, 'Enkripsi');
    cipher.set(result.out, index * 8);
    blockResults.push({
      blockNumber: index + 1,
      inputHex: bytesToHex(block),
      outputHex: bytesToHex(result.out),
      ...result
    });
  });

  return {
    plaintext,
    plainBytes,
    padded,
    padLength,
    keyText,
    keyBytes,
    baseKeys,
    roundKeys,
    cipher,
    blockResults
  };
}

async function decryptHex(cipherHex, keyText) {
  const cipherBytes = hexToBytes(cipherHex);
  if (cipherBytes.length % 8 !== 0) {
    throw new Error('Ciphertext harus kelipatan 8 byte atau 16 karakter hex.');
  }
  const keyBytes = await sha256Bytes(keyText);
  const { baseKeys, roundKeys } = deriveRoundKeysFromRawKeyBytes(keyBytes);
  const keyOrder = labelRoundKeys([...roundKeys].reverse()).map((entry, i) => ({
    value: entry.value,
    indexLabel: `K${32 - i}`
  }));
  const blocks = chunkBytes(cipherBytes);
  const paddedPlain = new Uint8Array(cipherBytes.length);
  const blockResults = [];

  blocks.forEach((block, index) => {
    const result = cryptBlock(block, keyOrder, index + 1, 'Dekripsi');
    paddedPlain.set(result.out, index * 8);
    blockResults.push({
      blockNumber: index + 1,
      inputHex: bytesToHex(block),
      outputHex: bytesToHex(result.out),
      ...result
    });
  });

  const { unpadded, padLength } = pkcs7Unpad(paddedPlain);
  const plaintext = new TextDecoder().decode(unpadded);

  return {
    cipherBytes,
    paddedPlain,
    plaintextBytes: unpadded,
    padLength,
    plaintext,
    keyText,
    keyBytes,
    baseKeys,
    roundKeys,
    blockResults
  };
}

function makeSummary(items) {
  return items.map(([label, value]) => `
    <div class="summary-item"><span>${escapeHtml(label)}</span><strong>${escapeHtml(String(value))}</strong></div>
  `).join('');
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

function dataGrid(items) {
  return `<div class="data-grid">${items.map(([label, value]) => `
    <div class="data-pill"><span>${escapeHtml(label)}</span><code>${escapeHtml(value)}</code></div>
  `).join('')}</div>`;
}

function keyGrid(keys, prefix = 'K') {
  return `<div class="key-grid">${keys.map((key, index) => `
    <div class="key-chip"><span>${prefix}${index + 1}</span><code>${toHex32(key)}</code></div>
  `).join('')}</div>`;
}

function roundTable(rows) {
  return `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Ronde</th>
            <th>Round Key</th>
            <th>Kiri Sebelum</th>
            <th>Kanan Sebelum</th>
            <th>(Kanan + Key) mod 2^32</th>
            <th>S-box</th>
            <th>RotL 11</th>
            <th>XOR</th>
            <th>Kiri Sesudah</th>
            <th>Kanan Sesudah</th>
            <th>Swap</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map(row => `
            <tr>
              <td>${row.round}</td>
              <td>${escapeHtml(row.keyIndex)} = <code>${toHex32(row.key)}</code></td>
              <td><code>${toHex32(row.beforeLeft)}</code></td>
              <td><code>${toHex32(row.beforeRight)}</code></td>
              <td><code>${toHex32(row.addition)}</code></td>
              <td><code>${toHex32(row.substituted)}</code></td>
              <td><code>${toHex32(row.rotated)}</code></td>
              <td><code>${toHex32(row.xorResult)}</code></td>
              <td><code>${toHex32(row.afterLeft)}</code></td>
              <td><code>${toHex32(row.afterRight)}</code></td>
              <td>${escapeHtml(row.swap)}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function blockDetails(blockResults) {
  return blockResults.map((block, idx) => `
    <details ${idx === 0 ? 'open' : ''}>
      <summary>Blok ${block.blockNumber}: ${block.inputHex} → ${block.outputHex}</summary>
      <div>
        ${dataGrid([
          ['Input blok 64-bit', block.inputHex],
          ['Kiri awal 32-bit', toHex32(block.initialLeft)],
          ['Kanan awal 32-bit', toHex32(block.initialRight)],
          ['Kiri akhir 32-bit', toHex32(block.finalLeft)],
          ['Kanan akhir 32-bit', toHex32(block.finalRight)],
          ['Output blok 64-bit', block.outputHex]
        ])}
        <br />
        ${roundTable(block.rows)}
      </div>
    </details>
  `).join('');
}

function renderEncryptSteps(result) {
  const container = $('#encrypt-steps');
  container.innerHTML = `
    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">1</span>Input Plaintext</h3></div>
      ${dataGrid([
        ['Plaintext', result.plaintext],
        ['Plaintext Hex UTF-8', bytesToHex(result.plainBytes)],
        ['Jumlah byte asli', `${result.plainBytes.length} byte`]
      ])}
    </article>

    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">2</span>Padding PKCS#7</h3></div>
      ${dataGrid([
        ['Padding ditambahkan', `${result.padLength} byte`],
        ['Hex setelah padding', bytesToHex(result.padded)],
        ['Jumlah blok 64-bit', `${result.blockResults.length} blok`]
      ])}
    </article>

    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">3</span>Pembentukan Kunci 256-bit</h3></div>
      ${dataGrid([
        ['Kunci alfabet', result.keyText],
        ['SHA-256 / 256-bit key', bytesToHex(result.keyBytes)]
      ])}
      <h3 style="margin-top:18px">8 Subkunci Dasar 32-bit</h3>
      ${keyGrid(result.baseKeys, 'X')}
      <h3 style="margin-top:18px">32 Round Key Enkripsi</h3>
      ${keyGrid(result.roundKeys, 'K')}
    </article>

    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">4</span>Simulasi Ronde Enkripsi per Blok</h3></div>
      ${blockDetails(result.blockResults)}
    </article>
  `;
}

function renderDecryptSteps(result, cipherHex) {
  const container = $('#decrypt-steps');
  container.innerHTML = `
    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">1</span>Input Ciphertext</h3></div>
      ${dataGrid([
        ['Ciphertext Hex', cipherHex.replace(/\s+/g, '').toLowerCase()],
        ['Jumlah byte ciphertext', `${result.cipherBytes.length} byte`],
        ['Jumlah blok 64-bit', `${result.blockResults.length} blok`]
      ])}
    </article>

    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">2</span>Pembentukan Kunci 256-bit</h3></div>
      ${dataGrid([
        ['Kunci alfabet', result.keyText],
        ['SHA-256 / 256-bit key', bytesToHex(result.keyBytes)]
      ])}
      <h3 style="margin-top:18px">8 Subkunci Dasar 32-bit</h3>
      ${keyGrid(result.baseKeys, 'X')}
      <h3 style="margin-top:18px">32 Round Key Asli</h3>
      ${keyGrid(result.roundKeys, 'K')}
      <p class="muted">Pada dekripsi, round key dipakai dari K32 ke K1.</p>
    </article>

    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">3</span>Simulasi Ronde Dekripsi per Blok</h3></div>
      ${blockDetails(result.blockResults)}
    </article>

    <article class="step-card">
      <div class="step-card__title"><h3><span class="step-number">4</span>Unpadding dan Hasil Akhir</h3></div>
      ${dataGrid([
        ['Plaintext padded hex', bytesToHex(result.paddedPlain)],
        ['Padding yang dibuang', `${result.padLength} byte`],
        ['Plaintext hex final', bytesToHex(result.plaintextBytes)],
        ['Plaintext final', result.plaintext]
      ])}
    </article>
  `;
}

function showError(area, message) {
  area.innerHTML = `<article class="step-card error"><h3>Error</h3><p>${escapeHtml(message)}</p></article>`;
}

function setTab(panelId) {
  document.querySelectorAll('.tab-button').forEach(button => {
    button.classList.toggle('active', button.dataset.tab === panelId);
  });
  document.querySelectorAll('.panel').forEach(panel => {
    panel.classList.toggle('active-panel', panel.id === panelId);
  });
}

async function handleEncrypt(event) {
  event.preventDefault();
  const steps = $('#encrypt-steps');
  try {
    const plaintext = cleanAndValidateText($('#plain-input').value, 'Plaintext');
    const keyText = cleanAndValidateText($('#encrypt-key').value, 'Kunci');
    const result = await encryptText(plaintext, keyText);
    const cipherHex = bytesToHex(result.cipher);
    lastCipherHex = cipherHex;
    $('#cipher-output').textContent = cipherHex;
    $('#cipher-base64-output').textContent = bytesToBase64(result.cipher);
    $('#encrypt-summary').innerHTML = makeSummary([
      ['Plain byte', `${result.plainBytes.length}`],
      ['Padded byte', `${result.padded.length}`],
      ['Blok diproses', `${result.blockResults.length}`],
      ['Round total', `${result.blockResults.length * 32}`]
    ]);
    renderEncryptSteps(result);
  } catch (error) {
    $('#cipher-output').textContent = '-';
    $('#cipher-base64-output').textContent = '-';
    $('#encrypt-summary').innerHTML = '';
    showError(steps, error.message);
  }
}

async function handleDecrypt(event) {
  event.preventDefault();
  const steps = $('#decrypt-steps');
  try {
    const cipherHex = $('#cipher-input').value.trim();
    const keyText = cleanAndValidateText($('#decrypt-key').value, 'Kunci');
    const result = await decryptHex(cipherHex, keyText);
    $('#plain-output').textContent = result.plaintext;
    $('#plain-hex-output').textContent = bytesToHex(result.plaintextBytes);
    $('#decrypt-summary').innerHTML = makeSummary([
      ['Cipher byte', `${result.cipherBytes.length}`],
      ['Blok diproses', `${result.blockResults.length}`],
      ['Padding dibuang', `${result.padLength} byte`],
      ['Round total', `${result.blockResults.length * 32}`]
    ]);
    renderDecryptSteps(result, cipherHex);
  } catch (error) {
    $('#plain-output').textContent = '-';
    $('#plain-hex-output').textContent = '-';
    $('#decrypt-summary').innerHTML = '';
    showError(steps, error.message);
  }
}

function selfTest() {
  const keyHex = 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
  const plainHex = 'fedcba9876543210';
  const expectedCipher = '4ee901e5c2d8ca3d';
  const keyBytes = hexToBytes(keyHex);
  const { roundKeys } = deriveRoundKeysFromRawKeyBytes(keyBytes);
  const keyOrder = labelRoundKeys(roundKeys);
  const encrypted = cryptBlock(hexToBytes(plainHex), keyOrder, 1, 'Self Test').out;
  const encryptedHex = bytesToHex(encrypted);
  const decryptOrder = labelRoundKeys([...roundKeys].reverse()).map((entry, i) => ({
    value: entry.value,
    indexLabel: `K${32 - i}`
  }));
  const decrypted = cryptBlock(encrypted, decryptOrder, 1, 'Self Test').out;
  const decryptedHex = bytesToHex(decrypted);
  const ok = encryptedHex === expectedCipher && decryptedHex === plainHex;

  $('#self-test-output').innerHTML = [
    `Plaintext       : ${plainHex}`,
    `Key 256-bit     : ${keyHex}`,
    `Expected cipher : ${expectedCipher}`,
    `Actual cipher   : ${encryptedHex}`,
    `Decrypt result  : ${decryptedHex}`,
    '',
    ok ? 'STATUS: LULUS ✅ Implementasi cocok dengan test vector.' : 'STATUS: GAGAL ❌ Cek kembali implementasi.'
  ].join('\n');
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.tab-button').forEach(button => {
    button.addEventListener('click', () => setTab(button.dataset.tab));
  });

  $('#encrypt-form').addEventListener('submit', handleEncrypt);
  $('#decrypt-form').addEventListener('submit', handleDecrypt);
  $('#run-self-test').addEventListener('click', selfTest);

  $('#copy-cipher').addEventListener('click', async () => {
    const value = $('#cipher-output').textContent;
    if (!value || value === '-') return;
    await navigator.clipboard.writeText(value);
    $('#copy-cipher').textContent = 'Tersalin!';
    setTimeout(() => $('#copy-cipher').textContent = 'Copy Cipher Hex', 1200);
  });

  $('#paste-last-cipher').addEventListener('click', () => {
    if (lastCipherHex) $('#cipher-input').value = lastCipherHex;
  });

  $('#reset-encrypt').addEventListener('click', () => {
    $('#plain-input').value = 'STEVEN RAHASIA';
    $('#encrypt-key').value = 'KUNCIRAHASIA';
    $('#cipher-output').textContent = '-';
    $('#cipher-base64-output').textContent = '-';
    $('#encrypt-summary').innerHTML = '';
    $('#encrypt-steps').innerHTML = '';
  });

  $('#reset-decrypt').addEventListener('click', () => {
    $('#cipher-input').value = '';
    $('#decrypt-key').value = 'KUNCIRAHASIA';
    $('#plain-output').textContent = '-';
    $('#plain-hex-output').textContent = '-';
    $('#decrypt-summary').innerHTML = '';
    $('#decrypt-steps').innerHTML = '';
  });
});
