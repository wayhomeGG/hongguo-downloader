/**
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 wayhomeGG <156513186+wayhomeGG@users.noreply.github.com>
 * Modified: 2026-12-21 (hongguo-downloader; upstream credits in NOTICE)
 */
/**
 * hongguo.js - 红果短剧核心协议层（2026-12 修复版）
 *
 * 背景：旧版 App 接口（api5-normal-sinfonlineb / multi_video_detail/preload）已失效，
 * 服务端返回 HTTP 200 空包；官网 player 页也只暴露前几集预览。现行可用链路：
 *   1. 匿名设备注册（device_register）拿 device_id / install_id（持久化复用）
 *   2. 完整分集：GET /reading/bookapi/directory/all_items/v/（v3 签名）
 *   3. 播放模型：POST /novel/player/video_model/v1/（v5 v04.10.03 签名，gzip JSON）
 *   4. CENC-AES-CTR 解密（decrypt.js，算法不变）
 *
 * 登录能力见 ./auth.js；所有签名算法见 ./sign.js。
 */
const axios = require('axios');
const crypto = require('crypto');
const zlib = require('zlib');
const sign = require('./sign');
const decrypt = require('./decrypt');

// ===== 常量 =====
const UA = 'com.phoenix.read/74932 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3; Cronet/TTNet)';
const VIDEO_REFERER = 'https://novel.snssdk.com/';

const SITE_ORIGIN = 'https://hongguoduanju.com';
const WEB_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const WEB_REFERER = SITE_ORIGIN + '/';

const DIRECTORY_HOSTS = ['api5-normal-sinfonlinea.fqnovel.com', 'api5-normal-sinfonlineb.fqnovel.com'];
const DIRECTORY_PATH = '/reading/bookapi/directory/all_items/v/';
const V5_MODEL_HOST = 'reading.snssdk.com';
const V5_MODEL_PATH = '/novel/player/video_model/v1/';

const PASSPORT_CSRF_DEFAULT = 'passport_csrf_token_default=0cbeb34f30a674b5a7821be5cde462f6';

// 设备注册（ttEncrypt: MAGIC + 随机32B + AES-128-CBC(SHA512(SHA512(rnd)+SALT), PKCS7(SHA512(data)+data))）
const KDF_SALT = Buffer.from(
  '4dd4c2e6b83162090e52b3c7a6733ba41cb2462b829ab58a196b39db57177524' +
  'f49baf7f08e8d68d26a72e37c1a95a2f1f05a51892aef2949732b62a38aadd58', 'hex');
const REGISTER_URL = 'https://log5-applog-lf.fqnovel.com/service/2/device_register/'
  + '?tt_data=a&cronet_version=8d40f833_2026-03-03&ttnet_version=4.2.243.31-douyin&use_store_region_cookie=1';
const REGISTER_APP_VERSION = '7.3.9.32';
const REGISTER_VERSION_CODE = 73932;

// ===== 存储（由 main.js 注入 store；未注入时退回进程内存）=====
let storeRef = null;
let memoryDevice = null;
function configure(options) {
  if (options && options.store) storeRef = options.store;
}
function loadSavedDevice() {
  try {
    if (storeRef && typeof storeRef.getDevice === 'function') {
      const d = storeRef.getDevice();
      if (d && d.device_id) return d;
    }
  } catch (_) {}
  return memoryDevice;
}
function saveDevice(d) {
  memoryDevice = d;
  try {
    if (storeRef && typeof storeRef.saveDevice === 'function') storeRef.saveDevice(d);
  } catch (e) { console.warn('[Hongguo] 保存设备身份失败:', e.message); }
}
function getSessionId() {
  try {
    if (storeRef && typeof storeRef.getAuth === 'function') {
      const a = storeRef.getAuth();
      if (a && a.sessionid) return a.sessionid;
    }
  } catch (_) {}
  return '';
}

// ===== 工具 =====
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

function buildQuery(pairs) {
  return pairs.map(([k, v]) => `${sign.encodeURIComponentStrict(k)}=${sign.encodeURIComponentStrict(v)}`).join('&');
}

// ===========================================================================
// 一、匿名设备注册
// ===========================================================================
function ttEncrypt(data) {
  const rnd = crypto.randomBytes(32);
  const derived = crypto.createHash('sha512').update(Buffer.concat([
    crypto.createHash('sha512').update(rnd).digest(), KDF_SALT,
  ])).digest();
  const body = Buffer.concat([crypto.createHash('sha512').update(data).digest(), data]);
  const cipher = crypto.createCipheriv('aes-128-cbc', derived.subarray(0, 16), derived.subarray(16, 32));
  const encrypted = Buffer.concat([cipher.update(body), cipher.final()]);
  return Buffer.concat([Buffer.from('746305100000', 'hex'), rnd, encrypted]);
}

function buildRegisterBody() {
  const now = Date.now();
  const cdid = crypto.randomUUID();
  const header = {
    display_name: '红果免费短剧',
    update_version_code: REGISTER_VERSION_CODE,
    manifest_version_code: REGISTER_VERSION_CODE,
    app_version_minor: REGISTER_APP_VERSION,
    aid: 8662,
    channel: 'update_64',
    package: 'com.phoenix.read',
    app_version: REGISTER_APP_VERSION,
    version_code: REGISTER_VERSION_CODE,
    sdk_version: '3.7.0-rc.34-fanqie-xiaoshuo',
    sdk_target_version: 29,
    git_hash: '3a88f4e',
    os: 'Android',
    os_version: '16',
    os_api: 36,
    device_model: '25053RT47C',
    device_brand: 'Redmi',
    device_manufacturer: 'Redmi',
    cpu_abi: 'arm64-v8a',
    release_build: 'b5e187f',
    density_dpi: 520,
    display_density: 'mdpi',
    resolution: '1280x2772',
    language: 'zh',
    timezone: 8,
    access: 'wifi',
    not_request_sender: 0,
    carrier: 'CHINA MOBILE',
    mcc_mnc: '46000',
    rom: 'eng.root.20231116.160340',
    rom_version: 'W528JS release-keys',
    cdid,
    sig_hash: '56a962410c494bbaf0b58dba20cae56f',
    openudid: crypto.randomBytes(8).toString('hex'),
    clientudid: crypto.randomUUID(),
    ipv6_list: [],
    region: 'CN',
    tz_name: 'Asia/Shanghai',
    tz_offset: 28800,
    sim_region: 'cn',
    sim_serial_number: [],
    oaid_may_support: false,
    req_id: crypto.randomUUID(),
    device_platform: 'android',
    custom: { account_region_src: 'fallback', account_region: 'cn', host_bit: 64, dragon_device_type: 'phone' },
    pre_installed_channel: '',
    apk_first_install_time: now,
    is_system_app: 0,
    sdk_flavor: 'china',
    guest_mode: 0,
  };
  const json = JSON.stringify({ magic_tag: 'ss_app_log', header, _gen_time: now });
  const encrypted = ttEncrypt(zlib.gzipSync(Buffer.from(json, 'utf8'), { level: 9 }));
  return { body: encrypted, cdid };
}

function pickNumericId(v) {
  if (typeof v === 'number') return v > 0 ? String(v) : '';
  if (typeof v === 'string' && /^\d+$/.test(v) && /[1-9]/.test(v) && v !== '0') return v;
  return '';
}

async function registerDevice() {
  const { body, cdid } = buildRegisterBody();
  const now = Date.now();
  const res = await axios.post(REGISTER_URL, body, {
    headers: {
      'Content-Type': 'application/octet-stream;tt-data=a',
      'User-Agent': `com.phoenix.read/72232 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3)`,
      'Accept': 'application/json',
      'log-encode-type': 'gzip',
      'x-ss-dp': '8662',
      'x-ss-req-ticket': String(now),
      'x-vc-bdturing-sdk-version': '4.0.3.cn',
      'lc': '101',
      'sdk-version': '2',
      'passport-sdk-version': '5051452',
      'x-neptune': '-8|50:51:59:30:40:47:49:39',
      'x-ss-stub': sign.md5HexUpper(body),
    },
    timeout: 20000,
    responseType: 'json',
  });
  const data = res.data || {};
  const deviceId = pickNumericId(data.device_id_str) || pickNumericId(data.device_id);
  const iid = pickNumericId(data.install_id_str) || pickNumericId(data.install_id);
  if (!deviceId || !iid) {
    throw new Error('设备注册失败：服务端未返回 device_id / install_id');
  }
  const device = {
    device_id: deviceId,
    iid,
    cdid,
    klink_egdi: data.klink_egdi || '',
    device_token: data.device_token || '',
    registeredAt: Date.now(),
    newUser: data.new_user === 1,
  };
  console.log(`[Hongguo] 匿名设备注册成功 device_id=${deviceId} iid=${iid} new_user=${data.new_user}`);
  return device;
}

let rotatingDevice = null;

/** 取当前匿名设备身份；没有（或 force=true）时注册一次并持久化 */
async function ensureDevice(force = false) {
  if (!force) {
    const saved = loadSavedDevice();
    if (saved && pickNumericId(saved.device_id) && pickNumericId(saved.iid)) return saved;
  }
  const device = await registerDevice();
  saveDevice(device);
  v5Signer = null;
  v5SignerDeviceId = '';
  return device;
}

/** 并发安全的「轮换身份」：同一时刻只注册一次 */
function rotateDevice() {
  if (!rotatingDevice) {
    rotatingDevice = registerDevice()
      .then((d) => {
        saveDevice(d);
        v5Signer = null;
        v5SignerDeviceId = '';
        return d;
      })
      .finally(() => { rotatingDevice = null; });
  }
  return rotatingDevice;
}

// ===========================================================================
// 二、v3 签名 GET（浏览族：完整分集目录）
// ===========================================================================
const V3_PROFILE = {
  device_platform: 'android', os: 'android', ssmix: 'a',
  channel: 'update_64', aid: '8662', app_name: 'novelread',
  version_code: '71332', version_name: '7.1.3.32',
  manifest_version_code: '71332', update_version_code: '71332',
  resolution: '1280*2772', dpi: '520', device_type: '25053RT47C', device_brand: 'Redmi',
  language: 'zh', os_api: '36', os_version: '16', ac: 'wifi',
  is_64_runtime: 'false', is_64_device: 'true', host_abi: 'arm64-v8a',
  dragon_device_type: 'phone', pv_player: '71332', is_x86_device: 'false',
  compliance_status: '0', need_personal_recommend: '1', player_so_load: '1',
  is_android_pad_screen: '0', rom_version: 'W528JS release-keys',
};
const V3_UA = 'com.phoenix.read/71332 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3; Cronet/TTNetVersion:04657795 2026-01-23 QuicVersion:c67e9834 2025-09-08)';

function newTraceId() {
  const seg = crypto.randomBytes(16).toString('hex');
  return `00-${seg}-${seg.slice(0, 16)}-01`;
}

async function signedGetV3(host, apiPath, extraParams, timeout = 20000) {
  const device = await ensureDevice();
  const khronos = Math.floor(Date.now() / 1000);
  const ticketBase = Date.now();
  const basePairs = [];
  for (const [k, v] of Object.entries(V3_PROFILE)) basePairs.push([k, String(v)]);
  basePairs.push(['cdid', device.cdid]);
  basePairs.push(['iid', device.iid]);
  basePairs.push(['device_id', device.device_id]);
  if (device.klink_egdi) basePairs.push(['klink_egdi', device.klink_egdi]);
  for (const [k, v] of Object.entries(extraParams || {})) basePairs.push([k, String(v)]);

  let ticket = ticketBase, query = '';
  for (let n = 0; n < 256; n++) {
    ticket = ticketBase + n;
    query = buildQuery([...basePairs, ['ts', String(khronos)], ['_rticket', String(ticket)]]);
    if (sign.branchOfV3(Buffer.from(query, 'utf8'), null, khronos) === 0) break;
  }
  const url = `https://${host}${apiPath}?${query}`;
  const sessionid = getSessionId();
  const headers = {
    cookie: sessionid ? `${PASSPORT_CSRF_DEFAULT}; sessionid=${sessionid}` : PASSPORT_CSRF_DEFAULT,
    accept: 'application/json; charset=utf-8,application/x-protobuf',
    'x-ss-req-ticket': String(ticket),
    'x-tt-request-tag': 't=0;n=0',
    'passport-sdk-version': '50561',
    'sdk-version': '2',
    'x-xs-from-web': '0',
    'x-reading-request': `${ticket + 1}-${crypto.randomInt(100000000, 999999999)}`,
    'x-vc-bdturing-sdk-version': '3.7.2.cn',
    lc: '101',
    'x-tt-store-region': 'cn-bj',
    'x-tt-store-region-src': 'did',
    'x-ss-dp': '8662',
    'x-tt-trace-id': newTraceId(),
    'User-Agent': V3_UA,
    'accept-encoding': 'gzip, deflate',
    'x-khronos': String(khronos),
    'x-ladon': sign.xLadon(khronos),
    'x-argus': sign.xArgus(khronos),
    'x-gorgon': sign.xGorgon(query, null, khronos, crypto.randomInt(0, 65536)),
    'x-helios': sign.xHelios(khronos, '1588093228'),
    'x-medusa': sign.buildMedusaV3(url, null, khronos, { device_id: device.device_id, version_name: V3_PROFILE.version_name }),
    'x-tt-dt': '',
  };
  const res = await axios.get(url, {
    headers, timeout, responseType: 'text', transformResponse: [(d) => d], validateStatus: () => true,
  });
  const text = typeof res.data === 'string' ? res.data : '';
  if (res.status !== 200) throw new Error(`目录接口 HTTP ${res.status}`);
  if (!text.trim()) {
    const err = new Error('目录接口返回空响应');
    err.emptyResponse = true;
    throw err;
  }
  try { return JSON.parse(text); } catch (_) {
    throw new Error(`目录接口响应不是合法 JSON: ${text.slice(0, 80)}`);
  }
}

// ===========================================================================
// 三、v5 签名 POST（播放族：视频模型）
// ===========================================================================
const V5_PROFILE_BASE = {
  device_platform: 'android', os: 'android', ssmix: 'a', channel: 'update_64', aid: '8662',
  app_name: 'novelread', version_code: '74732', version_name: '7.4.7.32',
  manifest_version_code: '74732', update_version_code: '74732', device_type: '25053RT47C',
  device_brand: 'Redmi', language: 'zh', os_api: '36', os_version: '16', ac: 'wifi',
  host_abi: 'arm64-v8a',
};
let v5Signer = null;
let v5SignerDeviceId = '';
function getV5Signer(device) {
  if (!v5Signer || v5SignerDeviceId !== device.device_id) {
    v5Signer = new sign.SignerV5({ ...V5_PROFILE_BASE, device_id: device.device_id, iid: device.iid, cdid: device.cdid });
    v5SignerDeviceId = device.device_id;
  }
  return v5Signer;
}

async function requestVideoModelV5(vid, device) {
  const signer = getV5Signer(device);
  const now = Date.now();
  const ts = Math.floor(now / 1000);
  const payload = JSON.stringify({
    video_id: String(vid), video_id_type: 0, device_level: 4, need_all_video_definition: true,
    need_mp4_align: false, use_os_player: false, video_platform: 1024, source: 4, from_video_id: '',
  });
  const body = sign.gzipSync(Buffer.from(payload, 'utf8'));
  const basePairs = [];
  for (const [k, v] of Object.entries(V5_PROFILE_BASE)) basePairs.push([k, String(v)]);
  basePairs.push(['iid', device.iid], ['cdid', device.cdid], ['device_id', device.device_id]);

  let ticket = now, query = '';
  for (let off = 0; off < 1024; off++) {
    ticket = now + off;
    query = buildQuery([...basePairs, ['_rticket', String(ticket)]]);
    if (sign.branchV5(query, body, ts) === 12) break;
  }
  const url = `https://${V5_MODEL_HOST}${V5_MODEL_PATH}?${query}`;
  const headers = {
    'User-Agent': 'okhttp/4.12.0',
    Accept: 'application/json',
    'Content-Encoding': 'gzip',
    'x-ss-stub': sign.md5HexUpper(body),
    'Content-Type': 'application/json; charset=utf-8',
    'x-khronos': String(ts),
    'x-helios': signer.helios(ts),
    'x-medusa': signer.medusaV5(url, body, ts),
  };
  const res = await axios.post(url, body, {
    headers, timeout: 20000, responseType: 'text', transformResponse: [(d) => d], validateStatus: () => true,
  });
  const text = typeof res.data === 'string' ? res.data : '';
  if (res.status !== 200) throw new Error(`播放模型接口 HTTP ${res.status}`);
  if (!text.trim()) {
    const err = new Error('播放模型接口返回空响应');
    err.emptyResponse = true;
    throw err;
  }
  let json;
  try { json = JSON.parse(text); } catch (_) { throw new Error('播放模型接口响应不是合法 JSON'); }
  const code = json.code !== undefined ? json.code : (json.BaseResp && json.BaseResp.StatusCode);
  if (code !== 0 && code !== '0') {
    throw new Error(`播放模型接口返回错误 code=${code} ${json.message || json.Message || ''}`.trim());
  }
  return json;
}

/** 播放模型请求：空响应/失败时轮换一次匿名身份重试 */
async function requestVideoModelWithRecovery(vid) {
  let device = await ensureDevice();
  let lastErr = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const json = await requestVideoModelV5(vid, device);
      return { json, device };
    } catch (e) {
      lastErr = e;
      if (attempt === 0) {
        try {
          console.warn('[Hongguo] 播放模型请求失败，轮换匿名身份后重试:', e.message);
          device = await rotateDevice();
        } catch (rotErr) {
          console.warn('[Hongguo] 轮换匿名身份失败:', rotErr.message);
          break;
        }
        await sleep(300);
      }
    }
  }
  throw lastErr || new Error('播放模型请求失败');
}

// ===========================================================================
// 四、播放模型解析（选流 + key_seed 解密 + 密钥信息）
// ===========================================================================
function decryptKeySeedUrl(value, keySeed) {
  try {
    const raw = Buffer.from(String(value), 'base64');
    if (raw.length < 20 || raw[0] !== 0xa8 || raw[2] !== 1 || raw[3] !== 0) return '';
    const seed = Buffer.from(String(keySeed), 'base64');
    const h = crypto.createHash('sha512').update(Buffer.concat([
      crypto.createHash('sha512').update(seed).digest(), KDF_SALT,
    ])).digest();
    const cipherBuf = raw.subarray(4, 4 + Math.floor((raw.length - 4) / 16) * 16);
    const decipher = crypto.createDecipheriv('aes-128-cbc', h.subarray(0, 16), h.subarray(16, 32));
    decipher.setAutoPadding(false);
    const bytes = Buffer.concat([decipher.update(cipherBuf), decipher.final()]);
    let end = bytes.length;
    const padding = bytes[end - 1];
    if (padding >= 1 && padding <= 16 && padding <= end) end -= padding;
    while (end > 0 && bytes[end - 1] === 0) end--;
    return bytes.subarray(0, end).toString('utf8');
  } catch (_) { return ''; }
}

function streamScore(v) {
  const meta = v.video_meta || {};
  const defStr = String(meta.definition || '');
  let defNum = 0;
  const m = defStr.match(/(\d+)\s*p/i);
  if (m) defNum = parseInt(m[1], 10);
  else {
    const map = { '4k': 2160, '2k': 1440, 'fhd': 1080, 'fullhd': 1080, 'hd': 720, 'sd': 480, 'ld': 360 };
    defNum = map[defStr.toLowerCase()] || 0;
  }
  const w = parseInt(meta.vwidth, 10) || 0;
  const h = parseInt(meta.vheight, 10) || 0;
  const bitrate = parseInt(meta.bitrate || meta.real_bitrate, 10) || 0;
  return { defNum, pixels: w * h, bitrate };
}

function resolveStreamUrl(v, model) {
  let url = String(v.main_url || v.backup_url || '');
  if (!url) return '';
  if (!/^https?:\/\//i.test(url)) {
    const seed = v.key_seed || (model && model.key_seed) || '';
    if (seed) {
      const plain = decryptKeySeedUrl(url, seed);
      if (plain) return plain;
    }
    return '';
  }
  return url.replace(/\\u002F/g, '/').replace(/\\u0026/g, '&').replace(/&amp;/g, '&');
}

/** 解析 video_model（字符串或对象）-> 最优流 {url, spadeA, codec, definition, source} */
function parseModelVideo(vm) {
  if (!vm) return null;
  if (typeof vm === 'string') {
    try { vm = JSON.parse(vm); } catch (_) { return null; }
  }
  const vl = vm.video_list || [];
  const rank = (codec) => {
    const c = String(codec || '').toLowerCase();
    if (['h265', 'h264', 'h265_hvc1', 'hevc', 'hvc1', 'avc1'].includes(c)) return 0;
    if (c === 'bytevc1') return 1;
    if (c === 'bytevc2') return 3;
    return 2;
  };
  let best = null, bestScore = null;
  for (const v of vl) {
    if (!v) continue;
    const url = resolveStreamUrl(v, vm);
    if (!url) continue;
    const meta = v.video_meta || {};
    const codec = meta.codec_type || v.codec_type || '';
    const ei = v.encrypt_info || {};
    const s = { ...streamScore(v), codecRank: rank(codec) };
    let better = false;
    if (!bestScore) better = true;
    else if (s.defNum !== bestScore.defNum) better = s.defNum > bestScore.defNum;
    else if (s.pixels !== bestScore.pixels) better = s.pixels > bestScore.pixels;
    else if (s.codecRank !== bestScore.codecRank) better = s.codecRank < bestScore.codecRank;
    else better = s.bitrate > bestScore.bitrate;
    if (better) {
      bestScore = s;
      best = {
        url,
        spadeA: ei.spade_a || v.spade_a || null,
        codec,
        definition: meta.definition || '',
        encryptionMethod: ei.encryption_method || '',
        source: 'app-v5',
      };
    }
  }
  return best;
}

function extractVideoModel(json, vid) {
  const data = (json && json.data) || {};
  let vm = data.video_model;
  if (vm == null) {
    const map = data['1004'] || data;
    if (map && typeof map === 'object') {
      let entry = map[String(vid)];
      if (!entry || typeof entry !== 'object') {
        const key = Object.keys(map).find((k) => /^\d+$/.test(k) && map[k] && typeof map[k] === 'object');
        entry = key ? map[key] : null;
      }
      if (entry && typeof entry === 'object') vm = entry.video_model;
    }
  }
  if (typeof vm === 'string') {
    try { vm = JSON.parse(vm); } catch (_) { vm = null; }
  }
  return vm || null;
}

// ===========================================================================
// 五、完整分集列表（App 目录接口为主，官网页面兜底）
// ===========================================================================
function normalizeVideoUrl(raw) {
  return String(raw || '')
    .replace(/\\u002F/g, '/')
    .replace(/\\u0026/g, '&')
    .replace(/&amp;/g, '&')
    .replace(/([?&])Range=[^&]*/gi, '$1')
    .replace(/[?&]$/, '');
}

function pickJsonString(text, key) {
  const m = text.match(new RegExp('"' + key + '"\\s*:\\s*"([^"]*)"'));
  return m ? m[1].replace(/\\u002F/g, '/').replace(/\\u0026/g, '&') : '';
}

async function fetchSiteHtml(url, timeout = 15000) {
  const res = await axios.get(url, {
    headers: {
      'User-Agent': WEB_UA,
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'zh-CN,zh;q=0.9',
      'Referer': WEB_REFERER,
    },
    timeout,
    responseType: 'text',
    transformResponse: [(d) => d],
    validateStatus: () => true,
  });
  if (res.status !== 200) throw new Error(`官网页面 HTTP ${res.status}`);
  return typeof res.data === 'string' ? res.data : '';
}

/** 官网详情页元信息：剧名 / 封面 / 总集数（仅用于补全元数据） */
async function fetchWebMeta(seriesId, timeout = 8000) {
  const html = await fetchSiteHtml(`${SITE_ORIGIN}/detail?series_id=${encodeURIComponent(seriesId)}`, timeout);
  let scope = html;
  const idx = html.indexOf('"seriesDetail"');
  if (idx >= 0) scope = html.slice(idx, idx + 6000);
  const name = pickJsonString(scope, 'series_name') || pickJsonString(html, 'series_name');
  const cover = pickJsonString(scope, 'series_cover') || pickJsonString(html, 'series_cover');
  const m = scope.match(/"episode_cnt"\s*:\s*(\d+)/) || html.match(/"episode_cnt"\s*:\s*(\d+)/);
  return { series_name: name, series_cover: cover, episode_cnt: m ? parseInt(m[1], 10) : 0 };
}

/** App 目录接口：一次返回全部有序分集（item_id 即视频 id） */
async function fetchDirectory(seriesId) {
  let lastErr = null;
  for (const host of DIRECTORY_HOSTS) {
    try {
      const json = await signedGetV3(host, DIRECTORY_PATH, { book_id: String(seriesId), need_version: 'true' });
      if (!json || json.code !== 0) {
        throw new Error('目录接口返回 code=' + (json && json.code) + ' ' + (json && json.message || ''));
      }
      const data = json.data || {};
      const items = data.item_data_list || [];
      if (!Array.isArray(items) || items.length === 0) throw new Error('目录接口未返回分集');
      const info = data.book_info || {};
      const title = info.book_name || info.original_book_name || '';
      const cover = info.thumb_url || info.expand_thumb_url || '';
      const episodes = [];
      for (let i = 0; i < items.length; i++) {
        const it = items[i] || {};
        const vid = String(it.item_id || '');
        if (!vid) continue;
        episodes.push({
          vid,
          vid_index: episodes.length + 1,
          title: it.title || `第${episodes.length + 1}集`,
          series_id: String(seriesId),
          series_title: title,
          cover,
        });
      }
      if (!episodes.length) throw new Error('目录接口分集为空');
      return { series_id: String(seriesId), series_title: title, cover, total: episodes.length, episodes };
    } catch (e) {
      lastErr = e;
      console.warn(`[Hongguo] 目录接口 ${host} 失败:`, e.message);
    }
  }
  throw lastErr || new Error('目录接口不可用');
}

/**
 * 官网兜底：从 player 页内嵌 JSON 取分集（当前官网只暴露前几集预览）
 */
async function fetchEpisodeListFromWeb(seriesId) {
  let html;
  try { html = await fetchSiteHtml(`${SITE_ORIGIN}/player/${encodeURIComponent(seriesId)}`); }
  catch (_) { html = await fetchSiteHtml(`${SITE_ORIGIN}/detail?series_id=${encodeURIComponent(seriesId)}`); }
  const m = html.match(/"vid_list"\s*:\s*\[([^\]]*)\]/);
  if (!m) throw new Error('官网页面未找到分集数据（vid_list）');
  const vids = m[1].split(',').map((s) => s.trim().replace(/^"|"$/g, '')).filter((s) => /^[A-Za-z0-9_\-]+$/.test(s));
  if (!vids.length) throw new Error('官网分集列表为空');
  let meta = { series_name: '', series_cover: '' };
  try { meta = await fetchWebMeta(seriesId); } catch (_) {}
  const seriesTitle = meta.series_name || pickJsonString(html, 'series_name') || '未命名短剧';
  const cover = meta.series_cover || pickJsonString(html, 'series_cover');
  const episodes = vids.map((vid, i) => ({
    vid, vid_index: i + 1, title: '', series_id: String(seriesId), series_title: seriesTitle, cover,
  }));
  return {
    series_id: String(seriesId), series_title: seriesTitle,
    cover: cover || (episodes[0] && episodes[0].cover) || '', total: episodes.length, episodes, source: 'web',
  };
}

/**
 * 获取全集剧集列表：App 目录接口（完整全集）→ 官网兜底（前几集预览）
 */
async function fetchEpisodeList(seriesId) {
  const sid = String(seriesId);
  // 官网元信息（剧名/封面）与 App 目录并行请求，互不阻塞
  const [metaRes, dirRes] = await Promise.allSettled([fetchWebMeta(sid), fetchDirectory(sid)]);
  const meta = metaRes.status === 'fulfilled' ? metaRes.value : null;
  if (dirRes.status === 'fulfilled') {
    const dir = dirRes.value;
    const title = (meta && meta.series_name) || dir.series_title || '未命名短剧';
    const cover = (meta && meta.series_cover) || dir.cover || '';
    const episodes = dir.episodes.map((e) => ({ ...e, series_title: title, cover: e.cover || cover }));
    console.log(`[Hongguo] 目录接口成功:《${title}》共 ${episodes.length} 集`);
    return { series_id: sid, series_title: title, cover, total: episodes.length, episodes, source: 'app-directory' };
  }
  const dirErr = dirRes.reason || new Error('目录接口不可用');
  console.warn('[Hongguo] App 目录接口不可用，改用官网兜底:', dirErr.message);
  try {
    const webData = await fetchEpisodeListFromWeb(sid);
    if (webData.episodes.length) {
      if (!webData.series_title || webData.series_title === '未命名短剧') {
        if (meta && meta.series_name) webData.series_title = meta.series_name;
      }
      if ((!webData.cover || webData.cover.length < 10) && meta && meta.series_cover) webData.cover = meta.series_cover;
      return webData;
    }
    throw new Error('官网分集列表为空');
  } catch (webErr) {
    throw new Error(`获取分集失败：App 目录接口不可用（${dirErr.message}），官网兜底也失败（${webErr.message}）`);
  }
}

// ===========================================================================
// 六、播放直链（v5 模型接口为主，官网明文直链兜底）
// ===========================================================================
async function fetchPlayUrlFromWeb(vid, sid) {
  const candidates = [];
  if (sid) candidates.push(`${SITE_ORIGIN}/player/${encodeURIComponent(sid)}/${encodeURIComponent(vid)}`);
  candidates.push(`${SITE_ORIGIN}/player/_/${encodeURIComponent(vid)}`);
  let lastErr = null;
  for (const url of candidates) {
    try {
      const html = await fetchSiteHtml(url);
      let m = html.match(/"main_url"\s*:\s*"([^"]+)"/);
      if (!m) m = html.match(/"contentUrl"\s*:\s*"([^"]+)"/);
      if (!m) continue;
      const videoUrl = normalizeVideoUrl(m[1]);
      if (!/^https?:\/\//i.test(videoUrl)) continue;
      return { url: videoUrl, spadeA: null, codec: '', source: 'web' };
    } catch (e) { lastErr = e; }
  }
  if (lastErr) console.warn('[Web] 取播放直链失败:', lastErr.message);
  return null;
}

/**
 * 获取单集播放直链与 spade_a
 * @returns {{url:string, spadeA:string|null, codec:string, source:string}}
 */
async function fetchPlayUrlSingle(vid, sid) {
  const id = String(vid || '');
  if (/^\d{6,}$/.test(id)) {
    try {
      const { json } = await requestVideoModelWithRecovery(id);
      const vm = extractVideoModel(json, id);
      const best = parseModelVideo(vm);
      if (best && best.url) {
        console.log(`[Hongguo] 播放模型成功 vid=${id} 清晰度=${best.definition || '?'} 编码=${best.codec || '?'} 加密=${best.spadeA ? '是' : '否'}`);
        return best;
      }
      console.warn('[Hongguo] 播放模型响应中未找到可用流，尝试官网兜底');
    } catch (e) {
      console.warn('[Hongguo] v5 播放模型失败，尝试官网兜底:', e.message);
    }
  }
  try {
    const web = await fetchPlayUrlFromWeb(vid, sid);
    if (web && web.url) return web;
  } catch (_) {}
  return { url: null, spadeA: null, codec: null, source: 'none' };
}

// ===========================================================================
// 七、分享链接 -> series_id（逻辑同旧版）
// ===========================================================================
async function resolveSeriesId(shareUrl) {
  const trimmed = String(shareUrl || '').trim();
  if (/^\d+$/.test(trimmed)) return trimmed;
  const res = await axios.get(trimmed, {
    headers: {
      'User-Agent': 'Mozilla/5.0 (Linux; Android 9; SM-N9860) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/88.0.4324.152 Mobile Safari/537.36',
    },
    timeout: 25000,
    maxRedirects: 10,
    responseType: 'text',
    transformResponse: [(d) => d],
  });
  const finalUrl = (res.request && res.request.res && res.request.res.responseUrl) || res.config.url || trimmed;
  let m = finalUrl.match(/video_series_id=(\d+)/);
  if (m) return m[1];
  m = finalUrl.match(/schemeParams[^&]*/);
  if (m) {
    const raw = decodeURIComponent(decodeURIComponent(m[0]));
    const jm = raw.match(/"video_id"\s*:\s*"(\d+)"/);
    if (jm) return jm[1];
  }
  const bodyText = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');
  m = bodyText.match(/video_series_id=(\d+)/) || bodyText.match(/"video_id"\s*:\s*"(\d+)"/) || bodyText.match(/"series_id"\s*:\s*"(\d+)"/);
  if (m) return m[1];
  throw new Error('无法从链接解析 series_id: ' + finalUrl);
}

/** 获取指定集的原始 video_model 对象（调试 / 诊断用） */
async function fetchVideoModel(vid) {
  const { json } = await requestVideoModelWithRecovery(String(vid));
  return extractVideoModel(json, String(vid));
}

module.exports = {
  // 配置
  configure,
  // 身份
  ensureDevice,
  rotateDevice,
  // 协议
  resolveSeriesId,
  fetchEpisodeList,
  fetchEpisodeListFromWeb,
  fetchPlayUrlSingle,
  fetchPlayUrlFromWeb,
  fetchWebMeta,
  fetchDirectory,
  fetchVideoModel,
  parseModelVideo,
  decryptKeySeedUrl,
  // 解密引擎
  deriveKey: decrypt.deriveKey,
  decryptMp4File: decrypt.decryptMp4File,
  decryptMp4Buffer: decrypt.decryptMp4Buffer,
  // 常量
  VIDEO_REFERER,
  UA,
};
