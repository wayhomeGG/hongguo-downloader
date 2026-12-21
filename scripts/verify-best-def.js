/**
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 wayhomeGG <156513186+wayhomeGG@users.noreply.github.com>
 * Modified: 2026-12-21 (hongguo-downloader; upstream credits in NOTICE)
 */
/**
 * 验证 parseModelVideo 选流逻辑：同一份 video_model 响应内，确认选中的是最高档
 * 用法: node scripts/verify-best-def.js [vid ...]
 *
 * 2026-12 修复后：数据来自新版 v5 播放模型接口（hongguo.fetchVideoModel）。
 */
const path = require('path');
const hongguo = require(path.join(__dirname, '..', 'src', 'native', 'hongguo'));

const vids = process.argv.slice(2).length
  ? process.argv.slice(2)
  : ['7664960983332310041', '7664961183094410265'];

function defNumber(defStr) {
  const m = String(defStr || '').match(/(\d+)\s*p/i);
  return m ? parseInt(m[1], 10) : 0;
}

(async () => {
  let allOk = true;
  for (const vid of vids) {
    try {
      const model = await hongguo.fetchVideoModel(vid);
      if (!model) throw new Error('播放模型为空');
      const best = hongguo.parseModelVideo(model);
      const defs = (model.video_list || []).map((v) => ({
        def: (v.video_meta || {}).definition || '',
        size: `${(v.video_meta || {}).vwidth}x${(v.video_meta || {}).vheight}`,
        br: (v.video_meta || {}).bitrate,
        codec: (v.video_meta || {}).codec_type || '',
        url: v.main_url,
      }));
      const topDef = defs.reduce((a, b) => (defNumber(b.def) > defNumber(a.def) ? b : a));
      const topDefs = defs.filter((d) => defNumber(d.def) === defNumber(topDef.def));
      const ok = !!best && topDefs.some((d) => d.url === best.url);
      if (!ok) allOk = false;
      console.log(`${ok ? '✅' : '❌'} vid=${vid} 档位=[${defs.map((d) => `${d.def}/${d.codec}`).join(', ')}] -> 选中 ${best ? `${best.definition} ${best.codec}` : '无'}`);
      if (!ok) console.log('  可选最高档:', topDefs.map((d) => String(d.url).slice(0, 80)).join(' | '));
    } catch (e) {
      allOk = false;
      console.log(`❌ vid=${vid} 失败: ${e.message}`);
    }
  }
  console.log(allOk ? '\n全部选中最高清晰度 ✅' : '\n存在未选中最高档的情况 ❌');
  process.exit(allOk ? 0 : 1);
})();
