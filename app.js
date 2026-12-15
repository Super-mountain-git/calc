'use strict';
/* =========================================================
   계산기 (위장 사진 보관함) — 앱
   ▼ 앱스크립트 배포 후 받은 "웹 앱 URL"을 여기에 붙여넣기
   ========================================================= */
const API_URL = 'https://script.google.com/macros/s/AKfycbzbS56syU-o5NzFTqY2g7h6EhU-azqy9bh1wd3A2svV8RkRpb_ioPpQ5MKjIZ-A6A3tDg/exec';

const IDLE_LOCK_MS = 5 * 60 * 1000;   // 5분 동안 손 안 대면 자동 잠금
const MAX_FILE = 35 * 1024 * 1024;    // 한 장 최대 35MB

/* ---------- 작은 도구들 ---------- */
const $ = (s) => document.querySelector(s);
const te = new TextEncoder();
const td = new TextDecoder();
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let toastTimer;
function toast(msg, ms = 2200) {
  const t = $('#toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer);
  if (ms) toastTimer = setTimeout(() => (t.hidden = true), ms);
}

/* ---------- 상태 ---------- */
const S = {
  status: null,      // 서버 상태 (초기화 여부, salt 등)
  raw: null,         // 마스터 열쇠 (잠금 해제 중에만 메모리에 존재)
  key: null,
  token: null,
  items: [],         // {id, created, trashed, hasThumb, meta:{name,type,album,note,taken}}
  view: 'all',       // 'all' | 'trash'
  album: '*',
  extraAlbums: [],
  thumbUrls: new Map(),
  origUrls: new Map(),
  uploading: false,
  busy: false
};

/* ---------- 서버 통신 ---------- */
async function api(body) {
  if (S.token && !body.t) body.t = S.token;
  const res = await fetch(API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain;charset=utf-8' },
    body: JSON.stringify(body)
  });
  const j = await res.json();
  if (!j.ok && j.err === 'auth' && S.key) { lock(); }
  return j;
}
async function getStatus(force) {
  if (!S.status || force) {
    const r = await api({ a: 'status' });
    if (!r.ok) throw new Error(r.err);
    S.status = r;
  }
  return S.status;
}

/* ---------- 암호화 ----------
   비밀번호 → (PBKDF2) → [열쇠를 잠그는 열쇠 | 서버 확인용 값]
   사진은 무작위 마스터 열쇠(AES-256-GCM)로 암호화되고,
   마스터 열쇠는 비밀번호용·복구코드용으로 각각 잠겨서 서버에 보관됩니다. */
async function derive(secret, saltB64, iters) {
  const base = await crypto.subtle.importKey('raw', te.encode(secret), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: iters }, base, 512));
  const wrapKey = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { wrapKey, auth: b64(bits.slice(32)) };
}
async function aesEnc(key, data) {
  const iv = rand(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return out;
}
async function aesDec(key, data) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(0, 12) }, key, data.subarray(12)));
}
async function wrapMaster(secret, salt, iters, raw) {
  const d = await derive(secret, salt, iters);
  return { auth: d.auth, wrapped: b64(await aesEnc(d.wrapKey, raw)) };
}
const REC_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function makeRecCode() {
  const r = rand(20);
  const s = Array.from(r, (b) => REC_CHARS[b % 32]).join('');
  return s.match(/.{5}/g).join('-');
}
const normRec = (s) => String(s).toUpperCase().replace(/[^A-Z0-9]/g, '');

/* =========================================================
   계산기
   ========================================================= */
const C = { cur: '0', acc: null, op: null, fresh: true, raw: '' };
function fmt(n) {
  if (!isFinite(n)) return 'Error';
  let s = String(parseFloat(n.toPrecision(12)));
  if (s.replace(/[-.]/g, '').length > 12) s = n.toExponential(6);
  return s;
}
function pretty(s) {
  if (s === 'Error' || s.includes('e')) return s;
  const neg = s.startsWith('-');
  const [i, d] = s.replace('-', '').split('.');
  const out = i.replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (d !== undefined ? '.' + d : '');
  return (neg ? '-' : '') + out;
}
function calcRender() {
  const d = $('#disp');
  const t = pretty(C.cur);
  d.textContent = t;
  const w = window.innerWidth - 50;
  d.style.fontSize = Math.min(84, Math.floor(w / (t.length * 0.62))) + 'px';
}
function compute(a, b, op) {
  if (op === '+') return a + b;
  if (op === '−') return a - b;
  if (op === '×') return a * b;
  if (op === '÷') return b === 0 ? NaN : a / b;
  return b;
}
function calcReset() { Object.assign(C, { cur: '0', acc: null, op: null, fresh: true, raw: '' }); calcRender(); }
function calcError() { C.cur = 'Error'; C.acc = null; C.op = null; C.fresh = true; C.raw = ''; calcRender(); }

function calcInput(k) {
  if (/^\d$/.test(k)) {
    if (C.fresh) { C.cur = k; C.fresh = false; }
    else if (C.cur.replace(/[-.]/g, '').length < 12) C.cur = C.cur === '0' ? k : C.cur + k;
    C.raw += k;
  } else if (k === '.') {
    if (C.fresh) { C.cur = '0.'; C.fresh = false; } else if (!C.cur.includes('.')) C.cur += '.';
    C.raw += 'x';
  } else if (k === 'AC') {
    calcReset(); return;
  } else if (k === '±') {
    if (C.cur !== '0' && C.cur !== 'Error') C.cur = C.cur.startsWith('-') ? C.cur.slice(1) : '-' + C.cur;
    C.raw += 'x';
  } else if (k === '%') {
    C.cur = fmt(parseFloat(C.cur) / 100); C.raw += 'x';
  } else if ('+−×÷'.includes(k)) {
    const v = parseFloat(C.cur);
    if (C.op !== null && !C.fresh) { C.acc = compute(C.acc, v, C.op); C.cur = fmt(C.acc); }
    else if (C.op === null) C.acc = v;
    C.op = k; C.fresh = true; C.raw = 'x';
  } else if (k === '=') {
    if (C.op === null) {
      const raw = C.raw;
      C.fresh = true; C.raw = '';
      // 숫자만 6~12자리 입력하고 '=' → 비밀번호 시도 (화면엔 아무 변화 없음)
      if (/^\d{6,12}$/.test(raw)) tryPin(raw);
    } else {
      C.cur = fmt(compute(C.acc, parseFloat(C.cur), C.op));
      C.acc = null; C.op = null; C.fresh = true; C.raw = '';
    }
  }
  calcRender();
}

// 키 입력 + AC 길게 누르기(2초) = 비밀번호 잊었을 때 복구
let acTimer = null;
$('#keys').addEventListener('click', (e) => {
  const b = e.target.closest('[data-k]');
  if (b) calcInput(b.dataset.k);
});
const acBtn = document.querySelector('[data-k="AC"]');
acBtn.addEventListener('pointerdown', () => {
  clearTimeout(acTimer);
  acTimer = setTimeout(() => { if (S.status && S.status.init) openRecovery(); }, 2000);
});
['pointerup', 'pointerleave', 'pointercancel'].forEach((ev) => acBtn.addEventListener(ev, () => clearTimeout(acTimer)));

/* =========================================================
   잠금 해제 / 최초 설정 / 복구
   ========================================================= */
async function tryPin(pin) {
  if (S.busy || S.key) return;
  S.busy = true;
  try {
    const st = await getStatus();
    if (!st.init) { await startSetup(pin); return; }
    if (st.lockedUntil > Date.now()) { calcError(); return; }
    const d = await derive(pin, st.pinSalt, st.iters);
    const r = await api({ a: 'unlock', auth: d.auth });
    if (r.ok) {
      const raw = await aesDec(d.wrapKey, unb64(r.wrapped));
      await openVault(raw, r.token);
    } else if (r.err === 'locked') {
      st.lockedUntil = r.until; calcError();
    }
    // 틀린 경우: 아무 반응 없음 (그냥 계산기)
  } catch (e) {
    console.error(e); calcError();
  } finally {
    S.busy = false;
  }
}

function openSheet(html) {
  const s = $('#sheet');
  s.innerHTML = `<div class="card">${html}</div>`;
  s.hidden = false;
  s.onclick = null;
  return s;
}
function closeSheet() { const s = $('#sheet'); s.hidden = true; s.innerHTML = ''; s.onclick = null; }
function waitBtn(s) {
  return new Promise((res) => {
    s.onclick = (e) => { const b = e.target.closest('[data-x]'); if (b && !b.disabled) res(b.dataset.x); };
  });
}
function pinInput(id, ph) {
  return `<input id="${id}" type="password" inputmode="numeric" pattern="[0-9]*" autocomplete="off" placeholder="${ph}">`;
}

// 새 비밀번호 두 번 받기 (보관함 안에서 / 복구 후)
async function askNewPin(title, desc) {
  const s = openSheet(`<h3>${title}</h3><p>${desc}</p>${pinInput('n1', '새 비밀번호 (숫자 6~12자리)')}${pinInput('n2', '한 번 더')}
    <div class="row"><button data-x="no">취소</button><button data-x="ok" class="pri">확인</button></div><p class="err" id="e"></p>`);
  while (true) {
    const x = await waitBtn(s);
    if (x === 'no') { closeSheet(); return null; }
    const a = $('#n1').value, b = $('#n2').value;
    if (!/^\d{6,12}$/.test(a)) { $('#e').textContent = '숫자 6~12자리로 입력해주세요.'; continue; }
    if (a !== b) { $('#e').textContent = '두 번 입력한 숫자가 달라요.'; continue; }
    return a;
  }
}

// 복구 코드 보여주고 "적어뒀어요" 체크 받기
async function showRecCode(code, isNew) {
  const s = openSheet(`<h3>${isNew ? '새 ' : ''}복구 코드</h3>
    <p>비밀번호를 잊었을 때 사진을 되찾는 <b>유일한 방법</b>이에요. 종이에 적거나 다른 안전한 곳에 꼭 보관하세요. 이 화면은 다시 볼 수 없어요.</p>
    <div class="code">${code}</div>
    ${isNew ? '<p style="color:#ffb340">이전 복구 코드는 이제 쓸 수 없어요.</p>' : ''}
    <label><input type="checkbox" id="ck"> 복구 코드를 따로 적어뒀어요</label>
    <div class="row"><button data-x="ok" class="pri" id="okb" disabled>완료</button></div>
    <p class="small">계산기에서 AC를 2초 동안 누르면 복구 화면이 열려요.</p>`);
  $('#ck').onchange = (e) => { $('#okb').disabled = !e.target.checked; };
  await waitBtn(s);
}

async function startSetup(pin) {
  const s = openSheet(`<h3>처음 설정</h3>
    <p>방금 입력한 ${pin.length}자리 숫자를 비밀번호로 써요. 확인을 위해 한 번 더 입력해주세요.</p>
    ${pinInput('p2', '비밀번호 한 번 더')}
    <div class="row"><button data-x="no">취소</button><button data-x="ok" class="pri">다음</button></div><p class="err" id="e"></p>`);
  while (true) {
    const x = await waitBtn(s);
    if (x === 'no') { closeSheet(); calcReset(); return; }
    if ($('#p2').value === pin) break;
    $('#e').textContent = '숫자가 달라요. 다시 입력해주세요.';
  }
  openSheet('<h3>준비 중…</h3><p>열쇠를 만들고 있어요.</p>');
  const st = await getStatus(true);
  const raw = rand(32);
  const rec = makeRecCode();
  const pinSalt = b64(rand(16)), recSalt = b64(rand(16));
  const pw = await wrapMaster(pin, pinSalt, st.iters, raw);
  const rw = await wrapMaster(normRec(rec), recSalt, st.iters, raw);
  await showRecCode(rec, false);
  openSheet('<h3>저장 공간 만드는 중…</h3>');
  const r = await api({ a: 'setup', pinSalt, pinAuth: pw.auth, pinWrapped: pw.wrapped, recSalt, recAuth: rw.auth, recWrapped: rw.wrapped });
  if (!r.ok) {
    openSheet(`<h3>설정 실패</h3><p>${esc(r.err)}</p><div class="row"><button data-x="ok">닫기</button></div>`);
    await waitBtn($('#sheet')); closeSheet(); return;
  }
  await getStatus(true);
  closeSheet();
  await openVault(raw, r.token);
}

async function openRecovery() {
  const s = openSheet(`<h3>복구</h3><p>처음 설정할 때 받은 복구 코드를 입력하세요.</p>
    <input id="rc" type="text" autocapitalize="characters" autocomplete="off" placeholder="XXXXX-XXXXX-XXXXX-XXXXX">
    <div class="row"><button data-x="no">취소</button><button data-x="ok" class="pri">확인</button></div><p class="err" id="e"></p>`);
  while (true) {
    const x = await waitBtn(s);
    if (x === 'no') { closeSheet(); return; }
    const code = normRec($('#rc').value);
    if (code.length !== 20) { $('#e').textContent = '복구 코드는 20글자예요.'; continue; }
    $('#e').textContent = '확인 중…';
    try {
      const st = await getStatus(true);
      const d = await derive(code, st.recSalt, st.iters);
      const r = await api({ a: 'recover', auth: d.auth });
      if (r.err === 'locked') { $('#e').textContent = '여러 번 틀려서 잠시 잠겼어요. 나중에 다시 해주세요.'; continue; }
      if (!r.ok) { $('#e').textContent = '복구 코드가 맞지 않아요.'; continue; }
      const raw = await aesDec(d.wrapKey, unb64(r.wrapped));
      S.token = r.token;
      const pin = await askNewPin('새 비밀번호', '복구 완료! 앞으로 쓸 새 비밀번호를 정해주세요.');
      if (!pin) { S.token = null; raw.fill(0); return; }
      await setPin(pin, raw);
      closeSheet();
      await openVault(raw, r.token);
      toast('새 비밀번호로 바꿨어요');
      return;
    } catch (e) {
      console.error(e); $('#e').textContent = '연결에 실패했어요.';
    }
  }
}

async function setPin(pin, raw) {
  const st = await getStatus();
  const salt = b64(rand(16));
  const w = await wrapMaster(pin, salt, st.iters, raw);
  const r = await api({ a: 'rewrap', kind: 'PIN', salt, auth: w.auth, wrapped: w.wrapped });
  if (!r.ok) throw new Error(r.err);
  st.pinSalt = salt;
}

/* =========================================================
   보관함
   ========================================================= */
async function openVault(raw, token) {
  S.raw = raw;
  S.key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  S.token = token;
  calcReset();
  $('#calc').hidden = true;
  $('#vault').hidden = false;
  bumpIdle();
  await loadList();
}

function lock() {
  if (S.raw) S.raw.fill(0);
  S.raw = null; S.key = null; S.token = null; S.items = [];
  S.album = '*'; S.view = 'all'; S.extraAlbums = [];
  for (const u of S.thumbUrls.values()) URL.revokeObjectURL(u);
  for (const u of S.origUrls.values()) URL.revokeObjectURL(u);
  S.thumbUrls.clear(); S.origUrls.clear();
  $('#grid').innerHTML = ''; $('#chips').innerHTML = ''; $('#vImg').removeAttribute('src');
  $('#viewer').hidden = true; $('#vault').hidden = true; $('#toast').hidden = true;
  closeSheet();
  $('#calc').hidden = false;
  calcReset();
}

// 다른 앱으로 나가면 즉시 잠금 + 일정 시간 안 쓰면 자동 잠금
document.addEventListener('visibilitychange', () => { if (document.hidden && S.key) lock(); });
window.addEventListener('pagehide', () => { if (S.key) lock(); });
let idleTimer;
function bumpIdle() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => { if (S.key && !S.uploading) lock(); else if (S.key) bumpIdle(); }, IDLE_LOCK_MS);
}
['touchstart', 'click', 'keydown'].forEach((ev) => document.addEventListener(ev, () => { if (S.key) bumpIdle(); }, { passive: true }));

async function loadList() {
  toast('불러오는 중…', 0);
  const r = await api({ a: 'list' });
  if (!S.key) return;
  if (!r.ok) { toast('불러오기 실패: ' + r.err); return; }
  const items = [];
  for (const it of r.items) {
    let meta = { name: '', type: 'image/jpeg', album: '', note: '' };
    try { meta = JSON.parse(td.decode(await aesDec(S.key, unb64(it.meta)))); } catch (e) { console.warn('meta', it.id); }
    items.push({ id: it.id, created: it.created, trashed: it.trashed, hasThumb: it.hasThumb, meta });
  }
  S.items = items;
  $('#toast').hidden = true;
  render();
}

function albums() {
  const set = new Set(S.extraAlbums);
  S.items.forEach((it) => { if (!it.trashed && it.meta.album) set.add(it.meta.album); });
  return [...set].sort();
}
function currentList() {
  return S.items
    .filter((it) => (S.view === 'trash' ? it.trashed : !it.trashed))
    .filter((it) => S.view === 'trash' || S.album === '*' || it.meta.album === S.album)
    .sort((a, b) => b.created - a.created);
}

function render() {
  // 앨범 칩
  const chips = $('#chips');
  if (S.view === 'trash') {
    chips.innerHTML = '';
    $('#title').textContent = '휴지통';
  } else {
    $('#title').textContent = '모음';
    chips.innerHTML = [`<button class="chip ${S.album === '*' ? 'on' : ''}" data-al="*">전체</button>`]
      .concat(albums().map((a) => `<button class="chip ${S.album === a ? 'on' : ''}" data-al="${esc(a)}">${esc(a)}</button>`))
      .concat(['<button class="chip" data-al="+">＋ 앨범</button>']).join('');
  }
  // 그리드
  const list = currentList();
  const grid = $('#grid');
  grid.innerHTML = list.map((it, i) =>
    `<div class="cell" data-i="${i}" data-id="${it.id}">${S.thumbUrls.has(it.id) ? `<img src="${S.thumbUrls.get(it.id)}">` : ''}${it.meta.note ? '<span class="dot"></span>' : ''}</div>`).join('');
  const empty = $('#empty');
  empty.hidden = list.length > 0;
  empty.innerHTML = S.view === 'trash'
    ? '휴지통이 비어 있어요.<br>여기로 보낸 사진도 지워지지 않고, 언제든 복원할 수 있어요.'
    : '아직 사진이 없어요.<br>아래 ＋ 버튼으로 추가하세요.';
  $('#tabAll').classList.toggle('on', S.view === 'all');
  $('#tabTrash').classList.toggle('on', S.view === 'trash');
  loadThumbs(list);
}

/* ---------- 썸네일 (암호화된 채로 기기에 캐시) ---------- */
let dbp;
function idb() {
  return dbp || (dbp = new Promise((res, rej) => {
    const r = indexedDB.open('c', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('t');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  }));
}
async function idbGet(k) {
  try {
    const db = await idb();
    return await new Promise((res) => {
      const q = db.transaction('t').objectStore('t').get(k);
      q.onsuccess = () => res(q.result); q.onerror = () => res(undefined);
    });
  } catch (e) { return undefined; }
}
async function idbPut(k, v) {
  try { const db = await idb(); db.transaction('t', 'readwrite').objectStore('t').put(v, k); } catch (e) { /* 캐시는 없어도 됨 */ }
}

let thumbRun = 0;
async function loadThumbs(list) {
  const run = ++thumbRun;
  const need = list.filter((it) => it.hasThumb && !S.thumbUrls.has(it.id));
  const missing = [];
  for (const it of need) {
    const enc = await idbGet(it.id);
    if (run !== thumbRun || !S.key) return;
    if (enc) await showThumb(it.id, enc); else missing.push(it.id);
  }
  for (let i = 0; i < missing.length; i += 20) {
    const ids = missing.slice(i, i + 20);
    const r = await api({ a: 'thumbs', ids });
    if (run !== thumbRun || !S.key || !r.ok) return;
    for (const id of ids) {
      if (!r.data[id]) continue;
      const enc = unb64(r.data[id]);
      idbPut(id, enc);
      await showThumb(id, enc);
    }
  }
}
async function showThumb(id, enc) {
  try {
    const bytes = await aesDec(S.key, enc);
    const url = URL.createObjectURL(new Blob([bytes], { type: 'image/jpeg' }));
    S.thumbUrls.set(id, url);
    const cell = document.querySelector(`.cell[data-id="${id}"]`);
    if (cell && !cell.querySelector('img')) cell.insertAdjacentHTML('afterbegin', `<img src="${url}">`);
  } catch (e) { console.warn('thumb', id); }
}

async function makeThumb(file) {
  try {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.src = url;
    await img.decode();
    const s = 360;
    const k = Math.max(s / img.naturalWidth, s / img.naturalHeight);
    const c = document.createElement('canvas');
    c.width = c.height = s;
    const w = img.naturalWidth * k, h = img.naturalHeight * k;
    c.getContext('2d').drawImage(img, (s - w) / 2, (s - h) / 2, w, h);
    URL.revokeObjectURL(url);
    const blob = await new Promise((res) => c.toBlob(res, 'image/jpeg', 0.8));
    return new Uint8Array(await blob.arrayBuffer());
  } catch (e) { return null; }
}

/* ---------- 올리기 ---------- */
$('#addBtn').onclick = () => { $('#file').value = ''; $('#file').click(); };
$('#file').onchange = (e) => handleFiles([...e.target.files]);

async function handleFiles(files) {
  if (!files.length || !S.key) return;
  S.uploading = true;
  let okCount = 0;
  const failed = [];
  const album = S.album === '*' ? '' : S.album;
  for (let i = 0; i < files.length; i++) {
    if (!S.key) break; // 잠겼으면 중단
    const f = files[i];
    toast(`${i + 1}/${files.length} 올리는 중… 앱을 닫지 마세요`, 0);
    try {
      if (f.size > MAX_FILE) throw new Error('너무 큼');
      const buf = new Uint8Array(await f.arrayBuffer());
      const thumb = await makeThumb(f);
      const meta = { name: f.name, type: f.type || 'image/jpeg', size: f.size, taken: f.lastModified, album, note: '' };
      const encO = await aesEnc(S.key, buf);
      const encT = thumb ? await aesEnc(S.key, thumb) : null;
      const encM = await aesEnc(S.key, te.encode(JSON.stringify(meta)));
      const r = await api({ a: 'upload', orig: b64(encO), thumb: encT ? b64(encT) : '', meta: b64(encM) });
      if (!r.ok) throw new Error(r.err);
      if (r.origSize !== encO.length) throw new Error('크기 불일치');
      S.items.push({ id: r.id, created: r.created, trashed: false, hasThumb: !!encT, meta });
      if (encT) idbPut(r.id, encT);
      okCount++;
    } catch (e) {
      console.error(e); failed.push(f.name || `${i + 1}번째`);
    }
  }
  S.uploading = false;
  $('#toast').hidden = true;
  if (!S.key) return;
  render();
  const s = openSheet(`<h3>${okCount}장 저장 완료</h3>
    <p>서버에 저장된 크기까지 확인했어요.${failed.length ? `<br><span style="color:#ff6b6b">실패 ${failed.length}장: ${esc(failed.join(', '))} — 다시 올려주세요.</span>` : ''}</p>
    <p>원본은 아직 아이폰 <b>사진 앱</b>에 남아 있어요. 완전히 숨기려면 사진 앱에서 지운 뒤 <b>'최근 삭제된 항목'</b>에서도 지워주세요.</p>
    <div class="row"><button data-x="ok" class="pri">확인</button></div>`);
  await waitBtn(s); closeSheet();
}

/* ---------- 탭 / 앨범 / 잠금 / 설정 ---------- */
$('#tabAll').onclick = () => { S.view = 'all'; render(); };
$('#tabTrash').onclick = () => { S.view = 'trash'; render(); };
$('#lockBtn').onclick = () => lock();
$('#chips').onclick = (e) => {
  const b = e.target.closest('[data-al]');
  if (!b) return;
  const al = b.dataset.al;
  if (al === '+') {
    const name = (prompt('새 앨범 이름') || '').trim();
    if (!name) return;
    if (!S.extraAlbums.includes(name)) S.extraAlbums.push(name);
    S.album = name;
  } else S.album = al;
  render();
};
$('#grid').onclick = (e) => {
  const c = e.target.closest('.cell');
  if (c) openViewer(Number(c.dataset.i));
};

$('#setBtn').onclick = async () => {
  const total = S.items.filter((i) => !i.trashed).length;
  const trash = S.items.length - total;
  const s = openSheet(`<h3>설정</h3>
    <p>사진 ${total}장 · 휴지통 ${trash}장</p>
    <button class="wide" data-x="pin">비밀번호 바꾸기</button>
    <button class="wide" data-x="rec">새 복구 코드 만들기</button>
    <p class="small" style="margin-top:12px">사진은 구글 드라이브 <b>calc-data</b> 폴더에 암호화되어 저장돼요. 이 앱에는 완전 삭제 기능이 없어요.
    <b>복구 코드 + 드라이브 폴더</b>만 있으면 폰을 바꾸거나 앱을 지워도 되찾을 수 있어요. 드라이브의 calc-data 폴더는 절대 지우지 마세요.</p>
    <div class="row"><button data-x="no">닫기</button></div>`);
  const x = await waitBtn(s);
  if (x === 'pin') {
    const pin = await askNewPin('비밀번호 바꾸기', '새 비밀번호를 정해주세요. 사진은 그대로예요.');
    if (pin) {
      try { await setPin(pin, S.raw); toast('비밀번호를 바꿨어요'); } catch (e) { toast('변경 실패: ' + e.message); }
    }
    closeSheet();
  } else if (x === 'rec') {
    const code = makeRecCode();
    const st = await getStatus();
    const salt = b64(rand(16));
    openSheet('<h3>만드는 중…</h3>');
    const w = await wrapMaster(normRec(code), salt, st.iters, S.raw);
    const r = await api({ a: 'rewrap', kind: 'REC', salt, auth: w.auth, wrapped: w.wrapped });
    if (r.ok) {
      st.recSalt = salt;
      await showRecCode(code, true);
    } else toast('실패: ' + r.err);
    closeSheet();
  } else closeSheet();
};

/* =========================================================
   크게 보기
   ========================================================= */
const V = { list: [], i: 0 };
function openViewer(i) {
  V.list = currentList(); V.i = i;
  $('#viewer').hidden = false;
  showAt(i);
}
$('#vClose').onclick = () => { $('#viewer').hidden = true; $('#vImg').removeAttribute('src'); };

async function getOrig(it) {
  if (S.origUrls.has(it.id)) return S.origUrls.get(it.id);
  const r = await api({ a: 'orig', id: it.id });
  if (!r.ok) throw new Error(r.err);
  const bytes = await aesDec(S.key, unb64(r.data));
  const url = URL.createObjectURL(new Blob([bytes], { type: it.meta.type || 'image/jpeg' }));
  // 원본은 메모리에 최대 6장만 유지
  if (S.origUrls.size >= 6) {
    const [k, u] = S.origUrls.entries().next().value;
    URL.revokeObjectURL(u); S.origUrls.delete(k);
  }
  S.origUrls.set(it.id, url);
  return url;
}

async function showAt(i) {
  const it = V.list[i];
  if (!it) return;
  V.i = i;
  const img = $('#vImg');
  const d = new Date(it.meta.taken || it.created);
  $('#vInfo').textContent = `${i + 1} / ${V.list.length} · ${d.getFullYear()}.${d.getMonth() + 1}.${d.getDate()}${it.meta.album ? ' · ' + it.meta.album : ''}`;
  $('#vNote').textContent = it.meta.note || '';
  $('#vTrash').textContent = it.trashed ? '복원' : '휴지통';
  if (S.thumbUrls.has(it.id)) { img.src = S.thumbUrls.get(it.id); img.classList.add('blur'); }
  try {
    const url = await getOrig(it);
    if (V.list[V.i] === it) { img.src = url; img.classList.remove('blur'); }
  } catch (e) { toast('원본을 불러오지 못했어요'); }
}

let tx = null;
$('#vStage').addEventListener('touchstart', (e) => { tx = e.touches[0].clientX; }, { passive: true });
$('#vStage').addEventListener('touchend', (e) => {
  if (tx === null) return;
  const dx = e.changedTouches[0].clientX - tx; tx = null;
  if (dx < -50 && V.i < V.list.length - 1) showAt(V.i + 1);
  else if (dx > 50 && V.i > 0) showAt(V.i - 1);
});

async function saveMeta(it) {
  const enc = await aesEnc(S.key, te.encode(JSON.stringify(it.meta)));
  const r = await api({ a: 'setMeta', id: it.id, meta: b64(enc) });
  if (!r.ok) toast('저장 실패: ' + r.err);
  return r.ok;
}

$('#vMemo').onclick = async () => {
  const it = V.list[V.i];
  const note = prompt('메모', it.meta.note || '');
  if (note === null) return;
  it.meta.note = note.trim();
  if (await saveMeta(it)) { $('#vNote').textContent = it.meta.note; render(); }
};
$('#vAlbum').onclick = async () => {
  const it = V.list[V.i];
  const list = albums();
  const name = prompt(`앨범 이름${list.length ? ` (있는 앨범: ${list.join(', ')})` : ''}\n비우면 앨범 없음`, it.meta.album || '');
  if (name === null) return;
  it.meta.album = name.trim();
  if (await saveMeta(it)) { render(); showAt(V.i); }
};
$('#vSave').onclick = async () => {
  const it = V.list[V.i];
  try {
    const url = await getOrig(it);
    const blob = await (await fetch(url)).blob();
    const file = new File([blob], it.meta.name || 'image.jpg', { type: blob.type });
    if (navigator.canShare && navigator.canShare({ files: [file] })) await navigator.share({ files: [file] });
    else { const a = document.createElement('a'); a.href = url; a.download = file.name; a.click(); }
  } catch (e) { if (e.name !== 'AbortError') toast('저장 실패'); }
};
$('#vTrash').onclick = async () => {
  const it = V.list[V.i];
  const to = !it.trashed;
  const r = await api({ a: 'setTrash', id: it.id, trashed: to });
  if (!r.ok) { toast('실패: ' + r.err); return; }
  it.trashed = to;
  toast(to ? '휴지통으로 옮겼어요 (지워지지 않아요)' : '복원했어요');
  $('#viewer').hidden = true;
  render();
};

/* ---------- 시작 ---------- */
calcRender();
window.addEventListener('resize', calcRender);
if (API_URL.startsWith('http')) getStatus().catch(() => {});
