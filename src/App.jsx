/**
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 wayhomeGG <156513186+wayhomeGG@users.noreply.github.com>
 * Modified: 2026-12-21 (hongguo-downloader; upstream credits in NOTICE)
 */
import React, { useState, useEffect, useCallback } from 'react';
import { Film, Download, Settings, Play, Sparkles, User } from './components/icons';
import HongguoDownload from './components/HongguoDownload';
import DownloadManager from './components/DownloadManager';
import SettingsPage from './components/Settings';
import Player from './components/Player';
import Browse from './components/Browse';
import LoginModal from './components/LoginModal';

const MENU = [
  { id: 'browse', label: '浏览', icon: Sparkles },
  { id: 'download', label: '红果下载', icon: Film },
  { id: 'player', label: '播放', icon: Play },
  { id: 'manager', label: '下载管理', icon: Download },
  { id: 'settings', label: '设置', icon: Settings },
];

export default function App() {
  const [page, setPage] = useState('browse');
  const [appInfo, setAppInfo] = useState(null); // { version, brand, appName }
  const [playerTarget, setPlayerTarget] = useState(null); // 浏览页点播 -> 播放页选中
  const [auth, setAuth] = useState({ loggedIn: false, user: null });
  const [showLogin, setShowLogin] = useState(false);

  const refreshAuth = useCallback(async () => {
    try {
      const res = await window.electronAPI.authStatus();
      setAuth(res || { loggedIn: false, user: null });
    } catch (_) {
      setAuth({ loggedIn: false, user: null });
    }
  }, []);

  useEffect(() => {
    window.electronAPI.getAppInfo().then((info) => {
      setAppInfo(info);
    });
    refreshAuth();
  }, [refreshAuth]);

  // 主进程发来的导航指令（例如浏览页点「立即播放」）
  useEffect(() => {
    if (!window.electronAPI.onNavigate) return undefined;
    return window.electronAPI.onNavigate((data) => {
      if (!data || !data.page) return;
      if (data.payload) setPlayerTarget({ ...data.payload, ts: Date.now() });
      setPage(data.page);
    });
  }, []);

  const handleLoggedIn = (user) => {
    setAuth({ loggedIn: true, user: user || null });
  };

  const handleLogout = async () => {
    try { await window.electronAPI.authLogout(); } catch (_) {}
    setAuth({ loggedIn: false, user: null });
  };

  const handleRefreshAccount = async () => {
    try {
      const res = await window.electronAPI.authRefresh();
      if (res && res.success) setAuth({ loggedIn: !!res.loggedIn, user: res.user || null });
      else refreshAuth();
    } catch (_) { refreshAuth(); }
  };

  const renderPage = () => {
    switch (page) {
      case 'browse':
        return <Browse onNavigate={setPage} />;
      case 'player':
        return <Player target={playerTarget} onNavigate={setPage} />;
      case 'manager':
        return <DownloadManager onNavigate={setPage} />;
      case 'settings':
        return <SettingsPage />;
      case 'download':
      default:
        return <HongguoDownload onNavigate={setPage} />;
    }
  };

  const user = auth.user || {};

  return (
    <div className="app-layout">
      {/* 左侧边栏 */}
      <div className="sidebar">
        <div className="sidebar-brand">
          <div className="logo">
            <Film size={18} />
          </div>
          <div>
            <div className="brand-text">{appInfo ? appInfo.brand : '红果短剧下载器'}</div>
            <div className="brand-sub">红果短剧下载器 v{appInfo ? appInfo.version : ''}</div>
          </div>
        </div>

        <div className="sidebar-menu">
          {MENU.map((item) => {
            const Icon = item.icon;
            return (
              <div
                key={item.id}
                className={`sidebar-item ${page === item.id ? 'active' : ''}`}
                onClick={() => setPage(item.id)}
              >
                <Icon size={18} />
                <span>{item.label}</span>
              </div>
            );
          })}
        </div>

        {/* 账号区：未登录显示登录按钮，已登录显示头像 / 昵称与账号操作 */}
        <div className="sidebar-account">
          {auth.loggedIn ? (
            <>
              <div className="sidebar-account-row">
                {user.avatar ? (
                  <img className="sidebar-avatar" src={user.avatar} alt="" referrerPolicy="no-referrer" />
                ) : (
                  <div className="sidebar-avatar placeholder"><User size={16} /></div>
                )}
                <div className="sidebar-account-meta">
                  <div className="sidebar-account-name" title={user.name || user.user_id || ''}>
                    {user.name || (user.user_id ? `用户 ${user.user_id}` : '已登录')}
                  </div>
                  <div className="sidebar-account-sub">已登录 · 红果账号</div>
                </div>
              </div>
              <div className="sidebar-account-actions">
                <button className="sidebar-account-btn" onClick={handleRefreshAccount}>刷新资料</button>
                <button className="sidebar-account-btn danger" onClick={handleLogout}>退出登录</button>
              </div>
            </>
          ) : (
            <button className="sidebar-login-btn" onClick={() => setShowLogin(true)}>
              <User size={16} />
              <span>登录红果账号</span>
            </button>
          )}
        </div>

        <div className="sidebar-footer">
          <div className="footer-note">AES-128 CENC 原生解密 · 无水印</div>
        </div>
      </div>

      {/* 右侧主体区域 */}
      <div className="main-wrapper">
        <div className="main-content">{renderPage()}</div>
      </div>

      {showLogin && (
        <LoginModal onClose={() => setShowLogin(false)} onLoggedIn={handleLoggedIn} />
      )}
    </div>
  );
}
