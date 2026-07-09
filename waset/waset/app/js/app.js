'use strict';
/**
 * WASET — Interface
 * Lógica de UI: abas, KDF, operações de cifra, arquivos, MAC, sobre.
 */

const C = window.CipherCore;

// ─── Estado global ────────────────────────────────────────────────
let currentKey = null;   // Uint8Array | null
let fileBuffer  = null;  // Uint8Array | null (arquivo carregado)
let fileName    = '';

// ─── Utilitários DOM ─────────────────────────────────────────────
const $ = id => document.getElementById(id);
const setStatus = (msg, type = 'info') => {
  const bar = $('status-bar');
  bar.className = `status-bar ${type}`;
  bar.querySelector('.status-msg').textContent = msg;
};
const setAlert = (id, msg, type = 'info') => {
  const el = $(id);
  if (!el) return;
  el.className = `alert alert-${type}`;
  el.textContent = msg;
};
const clearAlert = id => {
  const el=$(id);
  if (el) {
    el.className='alert';
    el.textContent='';
  }
};

// ─── Abas ─────────────────────────────────────────────────────────
function initTabs() {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      const pane = document.querySelector(`.tab-pane[data-tab="${target}"]`);
      if (pane) pane.classList.add('active');
    });
  });
}

// ─── Painel de chave ──────────────────────────────────────────────
function initKeyPanel() {
  document.querySelectorAll('input[name="key-mode"]').forEach(r => {
    r.addEventListener('change', () => {
      const isSenha = r.value === 'senha';
      $('pw-section').style.display  = isSenha ? '' : 'none';
      $('hex-section').style.display = isSenha ? 'none' : '';
    });
  });

  $('toggle-pw').addEventListener('click', () => {
    const inp = $('pw-input');
    inp.type = inp.type === 'password' ? 'text' : 'password';
    $('toggle-pw').textContent = inp.type === 'password' ? 'Mostrar' : 'Ocultar';
  });

  $('regen-salt').addEventListener('click', () => {
    $('salt-input').value = C.bytesToHex(C.randomBytes(16));
    setStatus("Novo salt gerado.", "info");
  });

  $('pw-input').addEventListener('input', updateStrength);

  $('gen-hex-key').addEventListener('click', () => {
    const bits = parseInt(document.querySelector('input[name="key-bits"]:checked').value);
    $('hex-key-input').value = C.bytesToHex(C.randomBytes(bits / 8));
    setStatus("Chave aleatória gerada.", "info");
  });

  $('btn-derive-key').addEventListener('click', deriveOrLoadKey);
}

function updateStrength() {
  const pw = $('pw-input').value;
  const { bits, label, pct } = C.estimateEntropy(pw);
  const bar = $('entropy-bar');
  const lbl = $('entropy-label');
  const colors = {
    'vazia': '#333', 'muito fraca': '#d64545', 'fraca': '#d97a2b',
    'razoável': '#b0a02f', 'boa': '#4f9a4f', 'excelente': '#3fae5c'
  };
  bar.style.width = pct + '%';
  bar.style.background = colors[label] || '#7A6130';
  lbl.textContent = pw ? `${bits.toFixed(0)} bits — ${label}` : '';
}

async function deriveOrLoadKey() {
  const btn = $('btn-derive-key');
  btn.disabled = true;
  const originalText = btn.innerHTML;
  btn.innerHTML = '<span class="spinner"></span> derivando…';
  clearAlert('key-alert');
  currentKey = null;

  try {
    const bits = parseInt(document.querySelector('input[name="key-bits"]:checked').value);
    const mode = document.querySelector('input[name="key-mode"]:checked').value;

    if (mode === 'senha') {
      const pw = $('pw-input').value;
      if (!pw) throw new Error("Senha vazia");
      const salt = $('salt-input').value.trim();
      currentKey = await C.deriveKey(pw, salt, bits);
    } else {
      const hexVal = $('hex-key-input').value.trim();
      currentKey = C.hexToBytes(hexVal);
      if (![16,24,32].includes(currentKey.length))
        throw new Error(`Chave inválida: ${currentKey.length*8} bits (use 128/192/256)`);
    }

    const preview = C.bytesToHex(currentKey).slice(0,24) + '…';
    setAlert('key-alert', `Chave carregada (${bits} bits): ${preview}`, 'ok');
    setStatus(`Chave de ${bits} bits pronta.`, 'ok');
  } catch(e) {
    setAlert('key-alert', `Erro: ${e.message}`, 'err');
    setStatus(e.message, 'err');
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalText;
  }
}

function requireKey() {
  if (!currentKey) throw new Error("Carregue a chave primeiro (painel acima).");
  return C.keySchedule(currentKey);
}

// ─── Aba: Texto ───────────────────────────────────────────────────
function initTextTab() {
  $('btn-encrypt-text').addEventListener('click', () => runTextOp('encrypt'));
  $('btn-decrypt-text').addEventListener('click', () => runTextOp('decrypt'));
  $('btn-clear-text').addEventListener('click', () => {
    $('text-input').value = '';
    $('text-output').textContent = '';
    clearAlert('text-alert');
    setStatus("Campos de texto limpos.");
  });
  $('btn-copy-text').addEventListener('click', () => copyOutput('text-output', 'btn-copy-text'));
}

function getTextMode() {
  return document.querySelector('input[name="text-mode"]:checked').value;
}

async function runTextOp(op) {
  clearAlert('text-alert');
  try {
    const sk = requireKey();
    const mode = getTextMode();
    const enc = new TextEncoder();
    const dec = new TextDecoder();

    if (op === 'encrypt') {
      const pt = $('text-input').value;
      if (!pt) throw new Error("Texto vazio");
      const data = enc.encode(pt);
      let result = '';

      if (mode === 'CBC') {
        const iv = C.randomBytes(16);
        const ct = C.cbcEncrypt(data, sk, iv);
        result = `ct:${C.bytesToHex(ct)}\niv:${C.bytesToHex(iv)}`;
      } else if (mode === 'CTR') {
        const nonce = C.randomBytes(16);
        const ct = C.ctrCrypt(data, sk, nonce);
        result = `ct:${C.bytesToHex(ct)}\nnonce:${C.bytesToHex(nonce)}`;
      } else if (mode === 'GCM') {
        const nonce = C.randomBytes(12);
        const aad = enc.encode('waset-aad');
        const { ct, tag } = C.gcmEncrypt(data, sk, aad, nonce);
        result = `ct:${C.bytesToHex(ct)}\nnonce:${C.bytesToHex(nonce)}\ntag:${C.bytesToHex(tag)}`;
      }
      $('text-output').textContent = result;
      setAlert('text-alert', `Encriptado (${mode}) — ${data.length} bytes.`, 'ok');
      setStatus(`Texto encriptado (${mode}).`, 'ok');

    } else {
      const raw = $('text-output').textContent.trim();
      if (!raw) throw new Error("Saída vazia — nada para decriptar");
      const parts = {};
      raw.split('\n').forEach(line => {
        const idx = line.indexOf(':');
        if (idx > 0) parts[line.slice(0,idx)] = line.slice(idx+1);
      });
      if (!parts.ct) throw new Error("Formato de criptograma inválido.");

      const ct = C.hexToBytes(parts.ct);
      let pt;
      if (mode === 'CBC') {
        if (!parts.iv) throw new Error("IV ausente para modo CBC.");
        pt = C.cbcDecrypt(ct, sk, C.hexToBytes(parts.iv));
      } else if (mode === 'CTR') {
        if (!parts.nonce) throw new Error("Nonce ausente para modo CTR.");
        pt = C.ctrCrypt(ct, sk, C.hexToBytes(parts.nonce));
      } else if (mode === 'GCM') {
        if (!parts.nonce || !parts.tag) throw new Error("Nonce ou Tag ausentes para modo GCM.");
        const nonce = C.hexToBytes(parts.nonce);
        const tag   = C.hexToBytes(parts.tag);
        const aad   = enc.encode('waset-aad');
        pt = C.gcmDecrypt(ct, sk, aad, nonce, tag);
      }
      $('text-output').textContent = dec.decode(pt);
      setAlert('text-alert', `Decriptado (${mode}) com sucesso.`, 'ok');
      setStatus(`Texto decriptado (${mode}).`, 'ok');
    }
  } catch(e) {
    const msg = e.message === 'AUTH_FAIL'
      ? 'GCM: autenticação falhou — texto adulterado ou chave errada.'
      : e.message;
    setAlert('text-alert', msg, 'err');
    setStatus(msg, 'err');
  }
}

// ─── Aba: Arquivo ─────────────────────────────────────────────────
function initFileTab() {
  const dz = $('drop-zone');
  const input = $('file-input-hidden');

  dz.addEventListener('click', () => input.click());
  dz.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') input.click(); });

  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('dragover'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
  dz.addEventListener('drop', e => {
    e.preventDefault();
    dz.classList.remove('dragover');
    if (e.dataTransfer.files.length) loadFile(e.dataTransfer.files[0]);
  });

  input.addEventListener('change', () => {
    if (input.files.length) loadFile(input.files[0]);
  });

  $('btn-encrypt-file').addEventListener('click', () => runFileOp('encrypt'));
  $('btn-decrypt-file').addEventListener('click', () => runFileOp('decrypt'));
}

function loadFile(file) {
  fileName = file.name;
  const reader = new FileReader();
  reader.onload = e => {
    fileBuffer = new Uint8Array(e.target.result);
    const size = fileBuffer.length;
    const sizeStr = size > 1024*1024
      ? (size/1024/1024).toFixed(2) + ' MB'
      : (size/1024).toFixed(1) + ' KB';
    $('drop-zone').innerHTML = `
      <span class="drop-icon">＋</span>
      <div>${file.name}</div>
      <div class="drop-filename">${sizeStr} · pronto para processar</div>`;
    setStatus(`Arquivo carregado: ${file.name} (${sizeStr})`, 'ok');
    clearAlert('file-alert');
  };
  reader.readAsArrayBuffer(file);
}

function setProgress(pct) {
  $('file-progress').style.width = pct + '%';
}

async function runFileOp(op) {
  clearAlert('file-alert');
  if (!fileBuffer) { setAlert('file-alert','Nenhum arquivo carregado.','err'); return; }
  try {
    const sk = requireKey();
    const mode = document.querySelector('input[name="file-mode"]:checked').value;
    const enc  = new TextEncoder();
    setProgress(20);

    let outBytes, outName;

    if (op === 'encrypt') {
      if (mode === 'CBC') {
        const iv = C.randomBytes(16);
        const ct = C.cbcEncrypt(fileBuffer, sk, iv);
        const hdr = enc.encode('WASET:CBC:');
        outBytes = new Uint8Array(hdr.length + 16 + ct.length);
        outBytes.set(hdr); outBytes.set(iv, hdr.length); outBytes.set(ct, hdr.length+16);
      } else if (mode === 'CTR') {
        const nonce = C.randomBytes(16);
        const ct = C.ctrCrypt(fileBuffer, sk, nonce);
        const hdr = enc.encode('WASET:CTR:');
        outBytes = new Uint8Array(hdr.length + 16 + ct.length);
        outBytes.set(hdr); outBytes.set(nonce, hdr.length); outBytes.set(ct, hdr.length+16);
      } else if (mode === 'GCM') {
        const nonce = C.randomBytes(12);
        const { ct, tag } = C.gcmEncrypt(fileBuffer, sk, enc.encode('waset-file'), nonce);
        const hdr = enc.encode('WASET:GCM:');
        outBytes = new Uint8Array(hdr.length + 12 + 16 + ct.length);
        outBytes.set(hdr); outBytes.set(nonce, hdr.length);
        outBytes.set(tag, hdr.length+12); outBytes.set(ct, hdr.length+28);
      }
      outName = fileName + '.waset';
      setAlert('file-alert',`Encriptado (${mode}): ${outName}`,'ok');

    } else {
      const dec = new TextDecoder();
      const hdrBytes = fileBuffer.slice(0, 10);
      const hdr = dec.decode(hdrBytes);
      if (hdr === 'WASET:CBC:') {
        const iv = fileBuffer.slice(10,26), ct = fileBuffer.slice(26);
        outBytes = C.cbcDecrypt(ct, sk, iv);
      } else if (hdr === 'WASET:CTR:') {
        const nonce = fileBuffer.slice(10,26), ct = fileBuffer.slice(26);
        outBytes = C.ctrCrypt(ct, sk, nonce);
      } else if (hdr === 'WASET:GCM:') {
        const nonce = fileBuffer.slice(10,22), tag = fileBuffer.slice(22,38), ct = fileBuffer.slice(38);
        outBytes = C.gcmDecrypt(ct, sk, enc.encode('waset-file'), nonce, tag);
      } else {
        throw new Error("Arquivo não reconhecido como formato WASET");
      }
      outName = fileName.endsWith('.waset') ? fileName.slice(0,-6) : fileName + '.dec';
      setAlert('file-alert',`Decriptado: ${outName}`,'ok');
    }

    setProgress(90);
    downloadBytes(outBytes, outName);
    setProgress(100);
    setTimeout(() => setProgress(0), 2000);
    setStatus(`${op === 'encrypt' ? 'Encriptado' : 'Decriptado'}: ${outName}`, 'ok');

  } catch(e) {
    setProgress(0);
    const msg = e.message === 'AUTH_FAIL'
      ? 'GCM: autenticação falhou — arquivo adulterado ou chave errada.'
      : e.message;
    setAlert('file-alert', msg, 'err');
    setStatus(msg, 'err');
  }
}

function downloadBytes(bytes, filename) {
  const blob = new Blob([bytes]);
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

// ─── Aba: MAC ─────────────────────────────────────────────────────
function initMACTab() {
  $('btn-sign').addEventListener('click', () => {
    clearAlert('mac-alert');
    try {
      if (!currentKey) throw new Error("Carregue a chave primeiro.");
      const msg = new TextEncoder().encode($('mac-input').value);
      if (!msg.length) throw new Error("Mensagem vazia");
      const tag = C.macSign(currentKey, msg);
      $('mac-tag').value = C.bytesToHex(tag);
      setAlert('mac-alert','Tag gerada (32 bytes). Guarde-a para verificação.','ok');
      setStatus('Mensagem assinada.','ok');
    } catch(e) {
      setAlert('mac-alert', e.message, 'err');
      setStatus(e.message, 'err');
    }
  });

  $('btn-verify-mac').addEventListener('click', () => {
    clearAlert('mac-alert');
    try {
      if (!currentKey) throw new Error("Carregue a chave primeiro.");
      const msg = new TextEncoder().encode($('mac-input').value);
      const tagHex = $('mac-tag').value.trim();
      if (!tagHex) throw new Error("Tag vazia");
      const tag = C.hexToBytes(tagHex);
      const ok = C.macVerify(currentKey, msg, tag);
      if (ok) {
        setAlert('mac-alert','Autêntico — tag válida, mensagem íntegra.','ok');
        setStatus('MAC verificado: OK.','ok');
      } else {
        throw new Error("Falha na autenticação — tag inválida.");
      }
    } catch(e) {
      setAlert('mac-alert', e.message, 'err');
      setStatus(e.message, 'err');
    }
  });

  $('btn-copy-tag').addEventListener('click', () => {
    const el = $('mac-tag');
    el.select();
    document.execCommand('copy');
    const originalText = $('btn-copy-tag').textContent;
    $('btn-copy-tag').textContent = 'copiado!';
    setTimeout(() => $('btn-copy-tag').textContent = originalText, 1500);
  });
}

// ─── Botão de Pânico ──────────────────────────────────────────────
function initPanicButton() {
  $('btn-panic').addEventListener('click', () => {
    if (confirm("Deseja realmente limpar todas as chaves e dados da sessão? Isso não pode ser desfeito.")) {
      currentKey = null;
      fileBuffer = null;
      fileName = '';
      $('pw-input').value = '';
      $('salt-input').value = C.bytesToHex(C.randomBytes(16));
      $('hex-key-input').value = '';
      $('text-input').value = '';
      $('text-output').textContent = '';
      $('mac-input').value = '';
      $('mac-tag').value = '';
      $('drop-zone').innerHTML = `
        <span class="drop-icon">＋</span>
        <div>Arraste um arquivo aqui ou clique para selecionar</div>`;

      document.querySelectorAll('.alert').forEach(el => {
        el.className = 'alert';
        el.textContent = '';
      });

      updateStrength();
      setStatus("Sessão limpa com sucesso.", "ok");
    }
  });
}

// ─── Utilitários UI ──────────────────────────────────────────────
function copyOutput(id, btnId) {
  const text = $(id).textContent || $(id).value;
  if (!text) return;
  navigator.clipboard.writeText(text).then(() => {
    const btn = $(btnId);
    const oldText = btn.textContent;
    btn.textContent = 'copiado!';
    setTimeout(() => btn.textContent = oldText, 1500);
  });
}

// ─── Inicialização ───────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initTabs();
  initKeyPanel();
  initTextTab();
  initFileTab();
  initMACTab();
  initPanicButton();

  $('salt-input').value = C.bytesToHex(C.randomBytes(16));

  setStatus("Pronto para uso.", "ok");
});
