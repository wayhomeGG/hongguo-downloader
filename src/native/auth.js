/**
 * auth.js - 红果官网账号登录（passport web 通道，纯 HTTPS，无需 App 签名）
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 wayhomeGG <156513186+wayhomeGG@users.noreply.github.com>
 * Modified: 2026-12-21
 *
 * 两种方式：
 *   1. 扫码登录：GET /passport/web/get_qrcode/ 取二维码 -> 轮询 check_qrconnect
 *      -> 确认后跟随 redirect 收 sessionid cookie -> account/info/v2 取资料
 *   2. 手机验证码：GET 取 csrf cookie -> POST /passport/web/send_code/（mobile/type 做 XOR5 hex 混淆）
 *      -> POST /passport/web/sms_login/ -> 收 sessionid -> 取资料
 *
 * 登录态保存为 store.auth（sessionid + 用户资料），后续 v3 签名请求自动附带 sessionid cookie。
 * 协议参考 N3urda/hongguoTV WebLogin.kt（GPL-3.0-only），登录流程按公开 HTTP 协议独立实现。
 */
const axios = require('axios');

const WEB_BASE = 'https://hongguoduanju.com';
const WEB_QUERY = {
  aid: '513755',
  passport_jssdk_version: '3.4.10',
  passport_jssdk_type: 'normal',
  account_sdk_source: 'web',
  is_from_ttaccountsdk: '1',
  language: 'zh',
};
const WEB_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36';

// ===== 存储 =====
let storeRef = null;
let memoryAuth = null;
function configure(options) {
  if (options && options.store) storeRef = options.store;
}
function loadAuth() {
  try {
    if (storeRef && typeof storeRef.getAuth === 'function') {
      const a = storeRef.getAuth();
      if (a && a.sessionid) return a;
    }
  } catch (_) {}
  return memoryAuth;
}
function saveAuth(auth) {
  memoryAuth = auth || null;
  try {
    if (storeRef && typeof storeRef.saveAuth === 'function') storeRef.saveAuth(auth || null);
  } catch (e) { console.warn('[Auth] 保存登录态失败:', e.message); }
}

// ===== cookie jar（仅当前登录流程使用）=====
let jar = {};
let currentQr = null;
let smsState = { mobile: '' };

function absorbCookies(setCookies) {
  if (!setCookies) return;
  const list = Array.isArray(setCookies) ? setCookies : [setCookies];
  for (const line of list) {
    const pair = String(line).split(';')[0];
    const idx = pair.indexOf('=');
    if (idx <= 0) continue;
    const name = pair.slice(0, idx).trim();
    const value = pair.slice(idx + 1).trim();
    if (name && value) jar[name] = value;
  }
}
function cookieHeader(extra) {
  const merged = { ...jar, ...(extra || {}) };
  return Object.entries(merged).filter(([k, v]) => k && v).map(([k, v]) => `${k}=${v}`).join('; ');
}
function jarHasSession() { return !!(jar.sessionid || jar.sessionid_ss); }
function clearJar() { jar = {}; }

function webHeaders(extra) {
  const headers = {
    'User-Agent': WEB_UA,
    'Accept': 'application/json, text/javascript',
    'Accept-Language': 'zh-CN,zh;q=0.9',
    'Referer': WEB_BASE + '/',
    'Origin': WEB_BASE,
  };
  const cookie = cookieHeader();
  if (cookie) headers.Cookie = cookie;
  const csrf = jar.passport_csrf_token;
  if (csrf) headers['x-tt-passport-csrf-token'] = csrf;
  return Object.assign(headers, extra || {});
}

async function webRequest(method, pathname, options = {}) {
  const { params = {}, form = null, absoluteUrl = null, timeout = 15000 } = options;
  let url;
  if (absoluteUrl) url = absoluteUrl;
  else {
    const qs = new URLSearchParams({ ...WEB_QUERY, ...params });
    url = `${WEB_BASE}${pathname}?${qs.toString()}`;
  }
  const cfg = {
    method,
    url,
    headers: webHeaders(form ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}),
    timeout,
    maxRedirects: 0,
    validateStatus: () => true,
    responseType: 'text',
    transformResponse: [(d) => d],
  };
  if (form) cfg.data = new URLSearchParams(form).toString();
  const res = await axios(cfg);
  absorbCookies(res.headers && res.headers['set-cookie']);
  let json = null;
  if (typeof res.data === 'string' && res.data.trim()) {
    try { json = JSON.parse(res.data); } catch (_) {}
  }
  return { status: res.status, headers: res.headers || {}, json, text: typeof res.data === 'string' ? res.data : '' };
}

/** 与客户端一致的参数混淆：逐字节 XOR 5 后转十六进制 */
function mix(value) {
  return Buffer.from(String(value), 'utf8').map((b) => (b ^ 5).toString(16).padStart(2, '0')).join('');
}

/** 手机号规范化：大陆号码补 +86 前缀；境外号码保留 +区号 */
function normalizeMobile(raw) {
  let s = String(raw || '').trim();
  if (!s) throw new Error('请输入手机号');
  if (s.startsWith('+')) {
    s = s.replace(/[^\d+\s]/g, '').replace(/\s+/g, ' ').trim();
    const m = s.match(/^\+86(\d{11})$/);
    if (m) return '+86 ' + m[1];
    if (/^\+86\d+$/.test(s)) return '+86 ' + s.slice(3);
    return s;
  }
  const digits = s.replace(/\D/g, '');
  if (digits.length !== 11) throw new Error('请输入 11 位大陆手机号，或使用 +区号 号码 的境外格式');
  return '+86 ' + digits;
}

function parseAccount(json) {
  const d = (json && json.data) || {};
  return {
    user_id: String(d.user_id_str || d.user_id || ''),
    name: d.name || d.screen_name || d.username || '',
    avatar: d.avatar_url || d.avatar || '',
  };
}

/** 用当前 jar（含 sessionid）获取账号资料 */
async function fetchAccountInfo() {
  const res = await webRequest('GET', '/passport/account/info/v2/');
  const json = res.json || {};
  const code = json.code !== undefined ? json.code : (json.message === 'success' ? 0 : -1);
  if (String(code) !== '0' && json.message !== 'success') {
    throw new Error('账号资料获取失败：' + (json.message || json.data && json.data.description || '会话无效'));
  }
  return parseAccount(json);
}

async function finalizeAuth(method) {
  const sessionid = jar.sessionid || jar.sessionid_ss || '';
  if (!sessionid) throw new Error('登录未完成：服务端没有下发 sessionid');
  let profile = { user_id: '', name: '', avatar: '' };
  try { profile = await fetchAccountInfo(); } catch (e) { console.warn('[Auth] 获取账号资料失败（保留登录态）:', e.message); }
  const auth = {
    sessionid,
    sessionid_ss: jar.sessionid_ss || '',
    user_id: profile.user_id,
    name: profile.name,
    avatar: profile.avatar,
    cookie: cookieHeader(),
    loginAt: Date.now(),
    method,
  };
  saveAuth(auth);
  console.log(`[Auth] 登录成功 method=${method} user=${auth.name || auth.user_id}`);
  return auth;
}

function authStatus() {
  const a = loadAuth();
  if (!a || !a.sessionid) return { loggedIn: false, user: null };
  return {
    loggedIn: true,
    user: {
      user_id: a.user_id || '', name: a.name || '', avatar: a.avatar || '',
      method: a.method || '', loginAt: a.loginAt || 0,
    },
  };
}

// ===========================================================================
// 扫码登录
// ===========================================================================
async function startQrLogin() {
  clearJar();
  currentQr = null;
  const res = await webRequest('GET', '/passport/web/get_qrcode/', { params: { next: WEB_BASE + '/' }, timeout: 20000 });
  const json = res.json || {};
  const data = json.data || {};
  if (json.message !== 'success' || !data.token) {
    throw new Error('获取登录二维码失败：' + (data.description || json.message || `HTTP ${res.status}`));
  }
  const source = String(data.qrcode || '');
  const image = source.startsWith('data:image/') ? source : 'data:image/png;base64,' + source.split('base64,').pop();
  const rawExpire = Number(data.expire_time || 0);
  let expiresIn = 180;
  if (rawExpire > 1000000000) expiresIn = Math.max(0, Math.min(600, rawExpire - Math.floor(Date.now() / 1000)));
  else if (rawExpire > 0) expiresIn = Math.max(0, Math.min(600, rawExpire));
  currentQr = { token: String(data.token), createdAt: Date.now() };
  return { token: currentQr.token, image, expiresIn };
}

/** 跟随确认跳转（只允许 hongguoduanju.com 域），收齐登录 cookie */
async function finishRedirect(redirectUrl, maxHops = 5) {
  let url;
  try { url = new URL(redirectUrl, WEB_BASE + '/').toString(); }
  catch (_) { throw new Error('登录确认跳转地址无效'); }
  for (let hop = 0; hop < maxHops; hop++) {
    let u;
    try { u = new URL(url); } catch (_) { throw new Error('登录确认跳转地址无效'); }
    if (u.protocol !== 'https:' || !(u.hostname === 'hongguoduanju.com' || u.hostname.endsWith('.hongguoduanju.com'))) {
      throw new Error('登录确认跳转到不支持的站点：' + u.hostname);
    }
    const res = await webRequest('GET', '', { absoluteUrl: url });
    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      url = new URL(res.headers.location, url).toString();
      continue;
    }
    if (res.status < 200 || res.status >= 300) throw new Error(`登录确认失败：HTTP ${res.status}`);
    return;
  }
  throw new Error('登录确认跳转次数过多');
}

/**
 * 轮询扫码状态（不阻塞）。
 * 返回 { status: 'new'|'scanned'|'confirmed'|'expired'|'error', signedIn, message, user? }
 */
async function pollQrLogin() {
  if (!currentQr || !currentQr.token) throw new Error('请先获取登录二维码');
  const res = await webRequest('GET', '/passport/web/check_qrconnect/', {
    params: { next: WEB_BASE + '/', token: currentQr.token },
  });
  const json = res.json || {};
  const data = json.data || {};
  if (json.message !== 'success' && json.message !== 'error') {
    return { status: 'error', signedIn: false, message: data.description || json.message || `HTTP ${res.status}` };
  }
  if (json.message === 'error') {
    const errCode = data.error_code;
    if (errCode === 7) return { status: 'new', signedIn: false, message: '操作过于频繁，请稍候再试' };
    return { status: 'error', signedIn: false, message: data.description || '查询扫码状态失败' };
  }
  const raw = String(data.status !== undefined ? data.status : '');
  const statusMap = { '1': 'new', 'new': 'new', '2': 'scanned', 'scanned': 'scanned', '3': 'confirmed', 'confirmed': 'confirmed', '5': 'expired', 'expired': 'expired' };
  const status = statusMap[raw] || 'unknown';
  if (status === 'expired') {
    currentQr = null;
    return { status: 'expired', signedIn: false, message: '二维码已过期，请重新获取' };
  }
  if (status === 'confirmed') {
    const redirect = data.redirect_url || '';
    if (redirect) {
      try { await finishRedirect(redirect); }
      catch (e) { return { status: 'confirmed', signedIn: false, message: e.message }; }
    }
    if (jarHasSession()) {
      const auth = await finalizeAuth('qr');
      currentQr = null;
      return { status: 'confirmed', signedIn: true, user: authStatus().user };
    }
    return { status: 'confirmed', signedIn: false, message: '已确认，但尚未收到登录态，请稍后重试' };
  }
  return { status, signedIn: false, message: status === 'scanned' ? '已扫码，请在手机红果 App 上确认登录' : '请使用红果 App 扫码' };
}

function cancelQrLogin() { currentQr = null; return { success: true }; }

// ===========================================================================
// 手机验证码登录（官网 passport web 通道）
// ===========================================================================
async function ensureCsrfCookie() {
  if (jar.passport_csrf_token) return;
  const res = await webRequest('GET', '/passport/web/get_qrcode/', { params: { next: WEB_BASE + '/' } });
  if (!jar.passport_csrf_token) {
    throw new Error('初始化登录会话失败：' + ((res.json && res.json.message) || `HTTP ${res.status}`));
  }
}

function throwPlatformError(json, fallback) {
  const data = (json && json.data) || {};
  let msg = data.description || (json && json.message) || fallback;
  const code = data.error_code;
  if (data.verify_center_decision_conf) msg = '平台要求先完成滑块验证，请稍后再试或改用扫码登录';
  else if (code === 7) msg = msg || '操作过于频繁，请稍后再试';
  const err = new Error(code !== undefined ? `${msg}（错误码 ${code}）` : msg);
  err.errorCode = code;
  err.retrySeconds = data.retry_time || 0;
  return err;
}

async function sendSmsCode(mobileRaw) {
  const mobile = normalizeMobile(mobileRaw);
  await ensureCsrfCookie();
  const res = await webRequest('POST', '/passport/web/send_code/', {
    form: {
      mobile: mix(mobile),
      type: mix('24'),
      mix_mode: '1',
      fixed_mix_mode: '1',
    },
  });
  const json = res.json || {};
  const data = json.data || {};
  if (json.message !== 'success') throw throwPlatformError(json, '验证码发送失败');
  smsState = { mobile };
  return {
    maskedMobile: data.mobile || mobile,
    retrySeconds: Number(data.retry_time || 60),
  };
}

async function verifySmsCode(mobileRaw, code) {
  const mobile = mobileRaw ? normalizeMobile(mobileRaw) : smsState.mobile;
  if (!mobile) throw new Error('请先获取验证码');
  const smsCode = String(code || '').trim();
  if (!smsCode) throw new Error('请输入验证码');
  await ensureCsrfCookie();
  const res = await webRequest('POST', '/passport/web/sms_login/', {
    form: {
      mobile: mix(mobile),
      code: mix(smsCode),
      login_only: 'true',
      mix_mode: '1',
      fixed_mix_mode: '1',
    },
  });
  const json = res.json || {};
  if (json.message !== 'success') throw throwPlatformError(json, '验证码登录失败');
  if (!jarHasSession()) throw new Error('登录成功但服务端未下发 sessionid，请重试');
  const auth = await finalizeAuth('sms');
  smsState = { mobile: '' };
  return authStatus().user;
}

// ===========================================================================
// 账号状态 / 退出
// ===========================================================================
async function refreshAccount() {
  const a = loadAuth();
  if (!a || !a.sessionid) return authStatus();
  try {
    // 以已保存的 cookie 覆盖当前 jar 再查询
    jar = {};
    for (const pair of String(a.cookie || `sessionid=${a.sessionid}`).split(';')) {
      const idx = pair.indexOf('=');
      if (idx > 0) jar[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
    }
    if (!jar.sessionid && !jar.sessionid_ss) jar.sessionid = a.sessionid;
    const profile = await fetchAccountInfo();
    const next = { ...a, ...profile, cookie: cookieHeader() };
    saveAuth(next);
    return authStatus();
  } catch (e) {
    console.warn('[Auth] 刷新账号资料失败:', e.message);
    return authStatus();
  }
}

function logout() {
  clearJar();
  smsState = { mobile: '' };
  currentQr = null;
  saveAuth(null);
  return { success: true, loggedIn: false };
}

module.exports = {
  configure,
  startQrLogin,
  pollQrLogin,
  cancelQrLogin,
  sendSmsCode,
  verifySmsCode,
  refreshAccount,
  getAuthStatus: authStatus,
  logout,
  normalizeMobile,
};
