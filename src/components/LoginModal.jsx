/**
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 wayhomeGG <156513186+wayhomeGG@users.noreply.github.com>
 * Created: 2026-12-21 (hongguo-downloader; upstream credits in NOTICE)
 */
import React, { useEffect, useRef, useState } from 'react';
import './LoginModal.css';
import { X, RefreshCw, Check, User, AlertCircle } from './icons';

/**
 * 红果账号登录弹窗
 * 两种方式：扫码登录（红果 App 扫一扫）/ 手机验证码登录（官网 passport 通道）
 */
export default function LoginModal({ onClose, onLoggedIn }) {
  const [tab, setTab] = useState('qr');

  // ===== 扫码登录状态 =====
  const [qrImage, setQrImage] = useState('');
  const [qrState, setQrState] = useState('loading'); // loading|ready|scanned|confirmed|expired|error
  const [qrMsg, setQrMsg] = useState('');
  const [qrLeft, setQrLeft] = useState(0);
  const pollTimer = useRef(null);

  // ===== 短信登录状态 =====
  const [mobile, setMobile] = useState('');
  const [code, setCode] = useState('');
  const [smsMsg, setSmsMsg] = useState('');
  const [smsErr, setSmsErr] = useState('');
  const [countdown, setCountdown] = useState(0);
  const [sending, setSending] = useState(false);
  const [verifying, setVerifying] = useState(false);

  const stopPolling = () => {
    if (pollTimer.current) {
      clearInterval(pollTimer.current);
      pollTimer.current = null;
    }
  };

  const loadQr = async () => {
    stopPolling();
    setQrState('loading');
    setQrMsg('');
    setQrImage('');
    try {
      const res = await window.electronAPI.authStartQr();
      if (!res || !res.success) {
        setQrState('error');
        setQrMsg((res && res.error) || '获取二维码失败');
        return;
      }
      setQrImage(res.image || '');
      setQrLeft(res.expiresIn || 180);
      setQrState('ready');
      pollTimer.current = setInterval(async () => {
        try {
          const r = await window.electronAPI.authPollQr();
          if (!r) return;
          if (r.signedIn) {
            stopPolling();
            setQrState('confirmed');
            if (onLoggedIn) onLoggedIn(r.user);
            setTimeout(() => { if (onClose) onClose(); }, 900);
            return;
          }
          if (r.status === 'scanned') {
            setQrState('scanned');
            setQrMsg(r.message || '已扫码，请在手机红果 App 上确认登录');
          } else if (r.status === 'expired') {
            stopPolling();
            setQrState('expired');
            setQrMsg(r.message || '二维码已过期，请刷新后重试');
          } else if (r.status === 'error') {
            setQrMsg(r.message || '查询扫码状态失败');
          } else if (r.status === 'new' && r.message) {
            setQrMsg(r.message);
          }
        } catch (_) { /* 单次轮询失败忽略，下个周期重试 */ }
      }, 2000);
    } catch (e) {
      setQrState('error');
      setQrMsg(e.message || '获取二维码失败');
    }
  };

  // 打开 / 切到扫码 tab 时加载二维码；关闭时清理轮询
  useEffect(() => {
    if (tab === 'qr' && !qrImage && qrState !== 'error') loadQr();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  useEffect(() => () => {
    stopPolling();
    try { window.electronAPI.authCancelQr && window.electronAPI.authCancelQr(); } catch (_) {}
  }, []);

  // 二维码有效期倒计时
  useEffect(() => {
    if (qrState !== 'ready' && qrState !== 'scanned') return undefined;
    const t = setInterval(() => {
      setQrLeft((v) => {
        if (v <= 1) {
          clearInterval(t);
          return 0;
        }
        return v - 1;
      });
    }, 1000);
    return () => clearInterval(t);
  }, [qrState]);

  useEffect(() => {
    if ((qrState === 'ready' || qrState === 'scanned') && qrLeft === 0) {
      stopPolling();
      setQrState('expired');
      setQrMsg('二维码已过期，请刷新后重试');
    }
  }, [qrLeft, qrState]);

  // 短信重发倒计时
  useEffect(() => {
    if (countdown <= 0) return undefined;
    const t = setInterval(() => setCountdown((v) => Math.max(0, v - 1)), 1000);
    return () => clearInterval(t);
  }, [countdown]);

  const handleSendSms = async () => {
    setSmsErr('');
    setSmsMsg('');
    if (!mobile.trim()) {
      setSmsErr('请输入手机号');
      return;
    }
    setSending(true);
    try {
      const res = await window.electronAPI.authSendSms(mobile.trim());
      if (!res || !res.success) {
        setSmsErr((res && res.error) || '验证码发送失败');
        if (res && res.retrySeconds) setCountdown(res.retrySeconds);
        return;
      }
      const secs = res.retrySeconds || 60;
      setSmsMsg(`验证码已发送至 ${res.maskedMobile || mobile.trim()}，${secs} 秒后可重发`);
      setCountdown(secs);
    } catch (e) {
      setSmsErr(e.message || '验证码发送失败');
    } finally {
      setSending(false);
    }
  };

  const handleVerify = async () => {
    setSmsErr('');
    setSmsMsg('');
    if (!mobile.trim()) { setSmsErr('请输入手机号'); return; }
    if (!code.trim()) { setSmsErr('请输入验证码'); return; }
    setVerifying(true);
    try {
      const res = await window.electronAPI.authVerifySms(mobile.trim(), code.trim());
      if (!res || !res.success) {
        setSmsErr((res && res.error) || '验证码登录失败');
        return;
      }
      if (onLoggedIn) onLoggedIn(res.user);
      if (onClose) onClose();
    } catch (e) {
      setSmsErr(e.message || '验证码登录失败');
    } finally {
      setVerifying(false);
    }
  };

  const maskLeft = (s) => {
    const sec = Math.max(0, s | 0);
    return `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, '0')}`;
  };

  return (
    <div className="login-mask" onMouseDown={(e) => { if (e.target === e.currentTarget && onClose) onClose(); }}>
      <div className="login-modal">
        <div className="login-head">
          <div className="login-title">
            <User size={18} />
            <span>登录红果账号</span>
          </div>
          <button className="login-close" onClick={onClose} title="关闭"><X size={16} /></button>
        </div>

        <div className="login-tabs">
          <button className={`login-tab ${tab === 'qr' ? 'active' : ''}`} onClick={() => setTab('qr')}>扫码登录</button>
          <button className={`login-tab ${tab === 'sms' ? 'active' : ''}`} onClick={() => setTab('sms')}>手机验证码</button>
        </div>

        {tab === 'qr' && (
          <div className="login-body login-qr-body">
            <div className={`login-qr-box state-${qrState}`}>
              {qrImage && qrState !== 'error' ? (
                <img src={qrImage} alt="登录二维码" className="login-qr-img" />
              ) : (
                <div className="login-qr-placeholder">
                  {qrState === 'loading' ? '二维码生成中…' : <AlertCircle size={28} />}
                </div>
              )}
              {qrState === 'scanned' && (
                <div className="login-qr-overlay">
                  <Check size={34} />
                  <span>已扫码，请在手机上确认</span>
                </div>
              )}
              {(qrState === 'expired' || qrState === 'confirmed') && (
                <div className="login-qr-overlay">
                  {qrState === 'confirmed' ? <Check size={34} /> : <RefreshCw size={30} />}
                  <span>{qrState === 'confirmed' ? '登录成功' : '二维码已过期'}</span>
                </div>
              )}
            </div>

            <div className="login-qr-tip">
              {qrState === 'loading' && '正在获取登录二维码…'}
              {qrState === 'ready' && (qrMsg || '打开「红果免费短剧」App → 我的 → 扫一扫')}
              {qrState === 'scanned' && (qrMsg || '已扫码，请在手机红果 App 上确认登录')}
              {qrState === 'expired' && (qrMsg || '二维码已过期，请刷新后重试')}
              {qrState === 'confirmed' && '登录成功，正在同步账号信息…'}
              {qrState === 'error' && (qrMsg || '获取二维码失败')}
            </div>

            <div className="login-qr-foot">
              {(qrState === 'ready' || qrState === 'scanned') && (
                <span className="login-qr-left">有效期剩余 {maskLeft(qrLeft)}</span>
              )}
              <button className="btn btn-outline login-refresh" onClick={loadQr} disabled={qrState === 'loading'}>
                <RefreshCw size={14} /> 刷新二维码
              </button>
            </div>
          </div>
        )}

        {tab === 'sms' && (
          <div className="login-body login-sms-body">
            <div className="login-field">
              <label>手机号</label>
              <div className="login-input-row">
                <input
                  className="login-input"
                  type="tel"
                  value={mobile}
                  onChange={(e) => setMobile(e.target.value)}
                  placeholder="大陆手机号，如 13800138000"
                  autoComplete="tel"
                />
                <button
                  className="btn btn-primary login-send-btn"
                  onClick={handleSendSms}
                  disabled={sending || countdown > 0}
                >
                  {sending ? '发送中…' : countdown > 0 ? `${countdown}s 后重发` : '获取验证码'}
                </button>
              </div>
            </div>
            <div className="login-field">
              <label>验证码</label>
              <input
                className="login-input"
                type="text"
                inputMode="numeric"
                maxLength={8}
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                placeholder="请输入短信验证码"
                autoComplete="one-time-code"
              />
            </div>

            {smsErr && <div className="login-msg login-msg-err"><AlertCircle size={14} /> {smsErr}</div>}
            {smsMsg && !smsErr && <div className="login-msg login-msg-ok"><Check size={14} /> {smsMsg}</div>}

            <button className="btn btn-primary login-submit" onClick={handleVerify} disabled={verifying}>
              {verifying ? '登录中…' : '登录'}
            </button>
            <div className="login-note">
              境外号码请使用 +区号 号码 格式（如 +886 0912345678）。验证码由红果官方通道发送。
            </div>
          </div>
        )}

        <div className="login-foot-note">
          登录态仅保存在本机，用于同步账号资料与后续接口请求；不会上传到任何第三方。
        </div>
      </div>
    </div>
  );
}
