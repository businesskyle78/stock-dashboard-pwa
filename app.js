(() => {
  'use strict';

  const STORAGE_KEYS = {
    CURRENCY: 'stock_v2_currency',
    PRIVACY: 'stock_v2_privacy',
    COLOR_MODE: 'stock-color-mode',
    ALERTS_CFG: 'stock_v2_alerts_cfg',
    ACTIVE_TAB: 'stock_v2_active_tab',
    PWA_PASS: 'stock_v2_pwa_pass'
  };

  const state = {
    data: null,
    cardsMap: null, // optional encrypted data-URI map for 7 portrait cards
    isLocalAdmin: false,
    isEncryptedMode: false,
    isLiveOverlay: false,
    liveUpdatedAt: null,
    currency: localStorage.getItem(STORAGE_KEYS.CURRENCY) || 'USD',
    privacy: localStorage.getItem(STORAGE_KEYS.PRIVACY) === 'true',
    colorMode: localStorage.getItem(STORAGE_KEYS.COLOR_MODE) || 'us',
    activeTab: localStorage.getItem(STORAGE_KEYS.ACTIVE_TAB) || 'overview',
    eqRangeDays: 65,
    holdingRoleFilter: 'ALL',
    selectedTicker: 'QQQM',
    stockChartDays: 65,
    userAlertsConfig: null
  };

  const esc = (val) =>
    String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');

  const showToast = (msg, isError = false) => {
    const el = document.getElementById('toastBox');
    if (!el) return;
    el.textContent = msg;
    el.classList.toggle('error', Boolean(isError));
    el.style.display = 'block';
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      el.style.display = 'none';
    }, 2800);
  };

  // Fallback for <dialog closedby="any"> in Safari per Modern Web Guidance
  const attachDialogLightDismiss = (dlg) => {
    if (!dlg || 'closedBy' in HTMLDialogElement.prototype) return;
    dlg.addEventListener('click', (event) => {
      if (event.target !== dlg) return;
      const rect = dlg.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) dlg.close();
    });
  };

  // Multi-currency & Privacy Formatters
  const getFxMultiplier = () => {
    const rates = state.data?.fx_rates || {};
    if (state.currency === 'KRW') return Number(rates.usdkrw || 1350);
    if (state.currency === 'THB') return Number(rates.usdthb || 34.0);
    return 1;
  };

  const fmtMoney = (usdVal, { signed = false, compact = false, forceUsd = false } = {}) => {
    if (state.privacy) return signed ? '±••••' : '••••';
    const numUsd = Number(usdVal || 0);
    const cur = forceUsd ? 'USD' : state.currency;
    const mult = forceUsd ? 1 : getFxMultiplier();
    const val = numUsd * mult;
    const abs = Math.abs(val);
    const sign = val < 0 ? '-' : signed && val > 0 ? '+' : '';

    if (cur === 'KRW') {
      if (compact && abs >= 100000000) return `${sign}₩${(abs / 100000000).toFixed(2)}억`;
      if (compact && abs >= 10000) return `${sign}₩${Math.round(abs / 10000).toLocaleString()}만`;
      return `${sign}₩${Math.round(abs).toLocaleString('ko-KR')}`;
    }
    if (cur === 'THB') {
      if (compact && abs >= 1000000) return `${sign}฿${(abs / 1000000).toFixed(2)}M`;
      return `${sign}฿${Math.round(abs).toLocaleString('en-US')}`;
    }
    if (compact && abs >= 10000) {
      return `${sign}$${(abs / 1000).toFixed(1)}k`;
    }
    return `${sign}$${abs.toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    })}`;
  };

  const fmtPriceUsd = (price) => {
    const n = Number(price || 0);
    return `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  };

  const fmtShares = (qty) => (state.privacy ? '••주' : `${Number(qty || 0).toLocaleString()}주`);

  const fmtPct = (pct, digits = 2) => {
    const n = Number(pct || 0);
    return `${n >= 0 ? '+' : ''}${n.toFixed(digits)}%`;
  };

  const signClass = (val) => (Number(val) > 0 ? 'pos' : Number(val) < 0 ? 'neg' : '');

  // Web Crypto PBKDF2 + AES-256-GCM Decryption for GitHub Pages PWA
  async function decryptBundle(bundle, passphrase) {
    const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    const salt = b64ToBytes(bundle.salt);
    const iv = b64ToBytes(bundle.iv);
    const ciphertext = b64ToBytes(bundle.ciphertext);
    const enc = new TextEncoder();

    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(passphrase),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations: Number(bundle.iterations || 210000),
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );

    const decryptedBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      ciphertext
    );
    return JSON.parse(new TextDecoder().decode(decryptedBuf));
  }

  // Detect Local MacBook Admin Server
  async function checkLocalServer() {
    if (location.protocol === 'file:') return false;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 1200);
      const res = await fetch('/api/health', { signal: ctrl.signal });
      clearTimeout(timer);
      if (!res.ok) return false;
      const json = await res.json();
      return Boolean(json?.ok && json?.mode === 'local-admin');
    } catch {
      return false;
    }
  }

  // Apply Live Quote Overlay onto state.data in memory
  function applyLiveQuotesMap(quotesMap) {
    if (!state.data || !quotesMap) return;
    const d = state.data;

    if (quotesMap['KRW=X']?.price > 0) {
      d.fx_rates.usdkrw = Number(quotesMap['KRW=X'].price.toFixed(2));
      d.fx_analysis.current_eval_usdkrw = d.fx_rates.usdkrw;
    }
    if (quotesMap['THB=X']?.price > 0) {
      d.fx_rates.usdthb = Number(quotesMap['THB=X'].price.toFixed(2));
      d.fx_analysis.current_eval_usdthb = d.fx_rates.usdthb;
    }

    let secVal = 0;
    let dayChangeSum = 0;
    for (const h of d.holdings) {
      const q = quotesMap[h.ticker];
      if (q && q.price > 0) {
        const prev = q.prevClose > 0 ? q.prevClose : h.latest_close_usd;
        h.latest_close_usd = Number(q.price.toFixed(2));
        h.technicals.ret_1d_pct = Number((((q.price - prev) / prev) * 100).toFixed(2));
        if (h.is_holding) {
          h.market_value_usd = Number((h.quantity * h.latest_close_usd).toFixed(2));
          h.day_gain_usd = Number((h.quantity * (q.price - prev)).toFixed(2));
          h.unrealized_gain_usd = Number((h.market_value_usd - h.cost_basis_usd).toFixed(2));
          h.unrealized_return_pct =
            h.cost_basis_usd > 0
              ? Number(((h.market_value_usd / h.cost_basis_usd - 1) * 100).toFixed(2))
              : 0;
        }
      }
      if (h.is_holding) {
        secVal += h.market_value_usd;
        dayChangeSum += Number(h.day_gain_usd || 0);
      }
    }

    for (const b of d.biotech_watchlist?.items || []) {
      const q = quotesMap[b.ticker];
      if (q && q.price > 0) {
        const prev = q.prevClose > 0 ? q.prevClose : b.latest_close_usd || q.price;
        b.latest_close_usd = Number(q.price.toFixed(2));
        b.ret_1d_pct = Number((((q.price - prev) / prev) * 100).toFixed(2));
      }
    }

    const s = d.portfolio_summary;
    s.securities_value_usd = Number(secVal.toFixed(2));
    s.portfolio_value_usd = Number((secVal + s.broker_cash_usd).toFixed(2));
    s.unrealized_gain_usd = Number((secVal - s.securities_cost_usd).toFixed(2));
    s.unrealized_return_pct =
      s.securities_cost_usd > 0
        ? Number(((secVal / s.securities_cost_usd - 1) * 100).toFixed(2))
        : 0;
    s.day_change_usd = Number(dayChangeSum.toFixed(2));
    s.day_change_pct =
      s.portfolio_value_usd - dayChangeSum > 0
        ? Number(((dayChangeSum / (s.portfolio_value_usd - dayChangeSum)) * 100).toFixed(2))
        : 0;

    for (const h of d.holdings) {
      if (h.is_holding && s.portfolio_value_usd > 0) {
        h.market_weight_pct = Number(((h.market_value_usd / s.portfolio_value_usd) * 100).toFixed(2));
      }
    }

    // Recompute FX illusion numbers
    const fx = d.fx_analysis;
    const avgKrw = Number(fx.avg_purchase_usdkrw || 1455.31);
    const curKrw = Number(d.fx_rates.usdkrw);
    fx.usdkrw_change_pct = Number(((curKrw / avgKrw - 1) * 100).toFixed(2));
    fx.total_eval_usd = s.securities_value_usd;
    fx.unrealized_gain_usd = s.unrealized_gain_usd;
    fx.unrealized_return_usd_pct = s.unrealized_return_pct;
    fx.total_eval_krw = Math.round(secVal * curKrw);
    fx.unrealized_gain_krw = fx.total_eval_krw - fx.total_cost_krw;
    fx.unrealized_return_krw_pct =
      fx.total_cost_krw > 0
        ? Number(((fx.total_eval_krw / fx.total_cost_krw - 1) * 100).toFixed(2))
        : 0;
    fx.stock_gain_effect_krw = Math.round(s.unrealized_gain_usd * avgKrw);
    fx.fx_translation_effect_krw = fx.unrealized_gain_krw - fx.stock_gain_effect_krw;

    state.isLiveOverlay = true;
    state.liveUpdatedAt = new Date().toLocaleTimeString('ko-KR', {
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  async function fetchLiveQuotes() {
    const btn = document.getElementById('liveQuoteBtn');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span aria-hidden="true">⏳</span><span class="btn-label-desktop">조회중</span>';
    }
    try {
      const symbols = [
        ...(state.data?.holdings || []).map((h) => h.ticker),
        ...(state.data?.biotech_watchlist?.items || []).map((b) => b.ticker),
        'KRW=X',
        'THB=X'
      ];
      const uniqueSymbols = [...new Set(symbols)];

      if (state.isLocalAdmin) {
        const res = await fetch('/api/live-quotes', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tickers: uniqueSymbols })
        });
        if (!res.ok) throw new Error('로컬 실시간 시세 응답 오류');
        const payload = await res.json();
        applyLiveQuotesMap(payload.quotes);
      } else {
        // Static PWA client-side fetch for public ticker symbols only
        const quotes = {};
        await Promise.all(
          uniqueSymbols.map(async (sym) => {
            const targetUrl = `https://query1.finance.yahoo.com/v8/finance/chart/${encodeURIComponent(sym)}?interval=1d&range=5d`;
            let json = null;
            try {
              const r = await fetch(targetUrl);
              if (r.ok) json = await r.json();
            } catch {}
            if (!json) {
              try {
                const proxyUrl = `https://api.allorigins.win/raw?url=${encodeURIComponent(targetUrl)}`;
                const r2 = await fetch(proxyUrl);
                if (r2.ok) json = await r2.json();
              } catch {}
            }
            const meta = json?.chart?.result?.[0]?.meta;
            if (meta?.regularMarketPrice) {
              quotes[sym] = {
                price: Number(meta.regularMarketPrice),
                prevClose: Number(meta.chartPreviousClose || meta.previousClose || meta.regularMarketPrice)
              };
            }
          })
        );
        if (!Object.keys(quotes).length) {
          throw new Error('브라우저에서 실시간 시세 서버에 연결할 수 없습니다.');
        }
        applyLiveQuotesMap(quotes);
      }
      renderAll();
      showToast(`실시간 시세·환율 반영 완료 (${state.liveUpdatedAt})`);
    } catch (err) {
      showToast(err.message || '실시간 시세 조회 실패', true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = state.isLiveOverlay
          ? `<span aria-hidden="true">🟢</span><span class="btn-label-desktop">${esc(state.liveUpdatedAt)}</span>`
          : '<span aria-hidden="true">🔄</span><span class="btn-label-desktop">실시간</span>';
      }
    }
  }

  // ==================== RENDERERS ====================

  function renderHeaderMeta() {
    const d = state.data;
    if (!d) return;
    const badge = document.getElementById('envModeBadge');
    if (badge) {
      badge.textContent = state.isLocalAdmin
        ? '💻 맥북 로컬 관리 모드'
        : state.isEncryptedMode
        ? '📱 아이폰 암호화 PWA'
        : '📂 정적 뷰어 모드';
    }
    const lockBtn = document.getElementById('lockNowBtn');
    if (lockBtn) lockBtn.hidden = !state.isEncryptedMode;

    const quickTradeBtn = document.getElementById('quickOpenTradeBtn');
    if (quickTradeBtn) quickTradeBtn.hidden = !state.isLocalAdmin;

    const fx = d.fx_rates || {};
    const liveTag = state.isLiveOverlay ? ` · 🟢 실시간(${state.liveUpdatedAt})` : '';
    document.getElementById('headerSubMeta').textContent =
      `기준일 ${d.price_date}${liveTag} · 환율 ₩${Number(fx.usdkrw || 1350).toLocaleString()} / ฿${Number(fx.usdthb || 34).toFixed(2)}`;

    // Sync active toolbar controls
    document.querySelectorAll('#currencyToggleGroup .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.currency === state.currency);
    });
    const privBtn = document.getElementById('privacyToggleBtn');
    const privIcon = document.getElementById('privacyIcon');
    const privLabel = document.getElementById('privacyLabel');
    if (privBtn) {
      privBtn.setAttribute('aria-pressed', String(state.privacy));
      if (privIcon) privIcon.textContent = state.privacy ? '🙈' : '👁️';
      if (privLabel) privLabel.textContent = state.privacy ? '숨김' : '금액';
    }
  }

  // TAB 1: Overview Bento Grid
  function renderHeroAndActionInbox() {
    const d = state.data;
    const s = d.portfolio_summary;
    const fx = d.fx_analysis;
    const div = d.dividend_tracker;

    const dayCls = s.day_change_usd >= 0 ? 'up' : 'down';
    const totCls = s.unrealized_gain_usd >= 0 ? 'up' : 'down';

    const stockEffKrw = Number(fx.stock_gain_effect_krw || 0);
    const fxEffKrw = Number(fx.fx_translation_effect_krw || 0);
    const maxAbsKrw = Math.max(1, Math.abs(stockEffKrw), Math.abs(fxEffKrw));
    const stockBarW = Math.min(100, Math.max(6, (Math.abs(stockEffKrw) / maxAbsKrw) * 100));
    const fxBarW = Math.min(100, Math.max(6, (Math.abs(fxEffKrw) / maxAbsKrw) * 100));

    document.getElementById('heroWorthCard').innerHTML = `
      <div class="card-header">
        <div>
          <div class="card-eyebrow">TOTAL NET WORTH (${esc(state.currency)})</div>
          <div class="hero-worth-val">${fmtMoney(s.portfolio_value_usd)}</div>
        </div>
        <div class="hero-sub-pills">
          <span class="stat-chip ${dayCls}" title="직전 거래일 대비 변동">
            일간 ${fmtMoney(s.day_change_usd, { signed: true })} (${fmtPct(s.day_change_pct)})
          </span>
          <span class="stat-chip ${totCls}" title="달러 기준 순수 주식 미실현 손익">
            주식손익 ${fmtMoney(s.unrealized_gain_usd, { signed: true })} (${fmtPct(s.unrealized_return_pct)})
          </span>
        </div>
      </div>

      <div class="mini-kpis-row">
        <div class="mini-kpi">
          <div class="mini-kpi-label">주식 평가금액</div>
          <div class="mini-kpi-val">${fmtMoney(s.securities_value_usd)}</div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">삼성증권 USD 예수금</div>
          <div class="mini-kpi-val">${fmtMoney(s.broker_cash_usd)}</div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">통합 가용 실탄 (바트 포함)</div>
          <div class="mini-kpi-val">${fmtMoney(s.total_deployable_cash_pool_usd)}</div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">세후 연 예상 배당금</div>
          <div class="mini-kpi-val pos">${fmtMoney(div?.annual_net_usd || 0)}</div>
        </div>
      </div>

      <div class="fx-decomp-box">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.35rem;font-size:0.76rem;">
          <strong>💱 원화 환율착시 분해 (매수평균 ₩${Number(fx.avg_purchase_usdkrw).toLocaleString()} → 현재 ₩${Number(fx.current_eval_usdkrw).toLocaleString()})</strong>
          <span class="${signClass(fx.unrealized_gain_krw)}" style="font-weight:800;">
            원화 ${state.privacy ? '••••' : `${fx.unrealized_gain_krw >= 0 ? '+' : '-'}₩${Math.abs(fx.unrealized_gain_krw).toLocaleString()} (${fmtPct(fx.unrealized_return_krw_pct)})`}
          </span>
        </div>
        <div class="fx-item">
          <div class="fx-item-top">
            <span style="color:var(--text-secondary);font-weight:600;">순수 달러 주가 손익</span>
            <strong class="${signClass(stockEffKrw)}">${state.privacy ? '••••' : `${stockEffKrw >= 0 ? '+' : '-'}₩${Math.abs(stockEffKrw).toLocaleString()}`}</strong>
          </div>
          <div class="fx-bar-track">
            <div class="fx-bar-fill" style="inline-size:${stockBarW}%;background:${stockEffKrw >= 0 ? 'var(--up-color)' : 'var(--down-color)'};"></div>
          </div>
        </div>
        <div class="fx-item">
          <div class="fx-item-top">
            <span style="color:var(--text-secondary);font-weight:600;">환율 변동 효과 (${fmtPct(fx.usdkrw_change_pct)})</span>
            <strong class="${fxEffKrw >= 0 ? 'pos' : 'warn-text'}">${state.privacy ? '••••' : `${fxEffKrw >= 0 ? '+' : '-'}₩${Math.abs(fxEffKrw).toLocaleString()}`}</strong>
          </div>
          <div class="fx-bar-track">
            <div class="fx-bar-fill" style="inline-size:${fxBarW}%;background:${fxEffKrw >= 0 ? 'var(--up-color)' : 'var(--warn-color)'};"></div>
          </div>
        </div>
      </div>
    `;

    // Action Inbox: filter active alerts by user preferences and prioritize actionable items
    const enabledCats = state.userAlertsConfig?.enabled_alert_categories || {};
    const filteredAlerts = (d.active_alerts || []).filter((a) => {
      const cfg = enabledCats[a.category];
      return !cfg || cfg.enabled !== false;
    });
    const topAlerts = filteredAlerts
      .sort((a, b) => {
        const rank = { CRITICAL: 0, OPPORTUNITY: 1, WARNING: 2, INFO: 3 };
        return (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9);
      })
      .slice(0, 3);

    document.getElementById('actionInboxCard').innerHTML = `
      <div class="card-header">
        <div>
          <div class="card-eyebrow">TODAY'S ACTION INBOX</div>
          <h2 class="card-title">🔔 오늘 점검할 핵심 액션 <span class="badge">${filteredAlerts.length}건</span></h2>
        </div>
        <button type="button" class="btn btn-sm" id="inboxGoHoldingsBtn">타점 상세 →</button>
      </div>
      <div style="display:flex;flex-direction:column;gap:0.6rem;">
        ${
          topAlerts.length
            ? topAlerts
                .map(
                  (al) => `
                <div class="inbox-item ${esc(al.severity)}">
                  <div class="inbox-head">
                    <span>${esc(al.badge)}</span>
                    <span>${esc(al.ticker)}</span>
                  </div>
                  <div class="inbox-title">${esc(al.title)}</div>
                  <div class="inbox-action">🎯 ${esc(al.action_advice)}</div>
                </div>
              `
                )
                .join('')
            : `<div class="inbox-item"><div class="inbox-title">현재 즉시 조치가 필요한 알림이 없습니다.</div></div>`
        }
      </div>
    `;

    document.getElementById('inboxGoHoldingsBtn')?.addEventListener('click', () => {
      switchTab('holdings');
    });
  }

  function renderEquityCurveAndMdd() {
    const eq = state.data?.equity_curve;
    const wrap = document.getElementById('eqChartSvgWrap');
    const tip = document.getElementById('eqChartTooltip');
    const mddWrap = document.getElementById('mddGaugeWrap');
    if (!eq?.series?.length || !wrap) return;

    const slice = eq.series.slice(-state.eqRangeDays);
    if (slice.length < 2) return;

    const basePort = slice[0].portfolio_usd || 1;
    const baseVoo = slice[0].voo_close || 1;
    const baseQqqm = slice[0].qqqm_close || 1;

    const norm = slice.map((pt) => ({
      date: pt.date,
      portPct: Number(((pt.portfolio_usd / basePort - 1) * 100).toFixed(2)),
      vooPct: Number(((pt.voo_close / baseVoo - 1) * 100).toFixed(2)),
      qqqmPct: Number(((pt.qqqm_close / baseQqqm - 1) * 100).toFixed(2)),
      portUsd: pt.portfolio_usd
    }));

    const allVals = norm.flatMap((p) => [p.portPct, p.vooPct, p.qqqmPct, 0]);
    const minV = Math.min(...allVals) - 1.2;
    const maxV = Math.max(...allVals) + 1.2;
    const span = Math.max(1, maxV - minV);

    const W = 640;
    const H = 210;
    const padL = 42;
    const padR = 14;
    const padT = 14;
    const padB = 26;

    const toX = (i) => padL + (i / (norm.length - 1)) * (W - padL - padR);
    const toY = (v) => padT + (1 - (v - minV) / span) * (H - padT - padB);

    const ptsPort = norm.map((p, i) => `${toX(i).toFixed(1)},${toY(p.portPct).toFixed(1)}`).join(' ');
    const ptsVoo = norm.map((p, i) => `${toX(i).toFixed(1)},${toY(p.vooPct).toFixed(1)}`).join(' ');
    const ptsQqqm = norm.map((p, i) => `${toX(i).toFixed(1)},${toY(p.qqqmPct).toFixed(1)}`).join(' ');
    const zeroY = toY(0).toFixed(1);

    const last = norm.at(-1);
    const setTooltipText = (pt) => {
      if (!tip || !pt) return;
      tip.innerHTML = `
        <span>📅 <strong>${esc(pt.date)}</strong></span>
        <span style="color:#10b981;">● 내 계좌 <strong>${fmtPct(pt.portPct)}</strong></span>
        <span style="color:#38bdf8;">● VOO(S&amp;P500) <strong>${fmtPct(pt.vooPct)}</strong></span>
        <span style="color:#a78bfa;">● QQQM(나스닥) <strong>${fmtPct(pt.qqqmPct)}</strong></span>
      `;
    };
    setTooltipText(last);

    wrap.innerHTML = `
      <svg id="eqInteractiveSvg" viewBox="0 0 ${W} ${H}" width="100%" height="210" role="img" aria-label="벤치마크 대비 포트폴리오 누적 수익률 차트" style="touch-action:pan-y;">
        <line x1="${padL}" y1="${zeroY}" x2="${W - padR}" y2="${zeroY}" stroke="currentColor" stroke-opacity="0.2" stroke-dasharray="4,4"/>
        <text x="${padL - 6}" y="${Number(zeroY) + 3}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.55">0%</text>
        <text x="${padL - 6}" y="${padT + 8}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.55">${fmtPct(maxV, 0)}</text>
        <text x="${padL - 6}" y="${H - padB}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.55">${fmtPct(minV, 0)}</text>

        <polyline fill="none" stroke="#a78bfa" stroke-width="1.6" stroke-dasharray="3,3" opacity="0.85" points="${ptsQqqm}"/>
        <polyline fill="none" stroke="#38bdf8" stroke-width="1.8" opacity="0.9" points="${ptsVoo}"/>
        <polyline fill="none" stroke="#10b981" stroke-width="2.7" points="${ptsPort}"/>

        <line id="eqCrosshair" x1="${toX(norm.length - 1)}" y1="${padT}" x2="${toX(norm.length - 1)}" y2="${H - padB}" stroke="currentColor" stroke-opacity="0.28" stroke-width="1"/>
        <circle id="eqDotPort" cx="${toX(norm.length - 1)}" cy="${toY(last.portPct)}" r="4.5" fill="#10b981"/>

        <text x="${padL}" y="${H - 6}" font-size="10" fill="currentColor" opacity="0.55">${esc(norm[0].date)}</text>
        <text x="${W - padR}" y="${H - 6}" text-anchor="end" font-size="10" fill="currentColor" opacity="0.55">${esc(last.date)}</text>
      </svg>
    `;

    const svgEl = document.getElementById('eqInteractiveSvg');
    const crossEl = document.getElementById('eqCrosshair');
    const dotEl = document.getElementById('eqDotPort');
    const handlePointer = (clientX) => {
      const rect = svgEl.getBoundingClientRect();
      const relX = ((clientX - rect.left) / Math.max(1, rect.width)) * W;
      const ratio = Math.max(0, Math.min(1, (relX - padL) / (W - padL - padR)));
      const idx = Math.round(ratio * (norm.length - 1));
      const pt = norm[idx];
      if (!pt) return;
      const cx = toX(idx);
      crossEl.setAttribute('x1', cx);
      crossEl.setAttribute('x2', cx);
      dotEl.setAttribute('cx', cx);
      dotEl.setAttribute('cy', toY(pt.portPct));
      setTooltipText(pt);
    };

    svgEl.addEventListener('pointermove', (e) => handlePointer(e.clientX));
    svgEl.addEventListener('pointerleave', () => {
      const cx = toX(norm.length - 1);
      crossEl.setAttribute('x1', cx);
      crossEl.setAttribute('x2', cx);
      dotEl.setAttribute('cx', cx);
      dotEl.setAttribute('cy', toY(last.portPct));
      setTooltipText(last);
    });

    // MDD Gauge vs -20% Warning
    const curMdd = Number(eq.current_mdd_pct || 0);
    const warnMdd = Number(eq.mdd_warning_pct || -20);
    const mddRatio = Math.min(100, Math.max(2, (Math.abs(curMdd) / Math.abs(warnMdd)) * 100));
    const mddColor = Math.abs(curMdd) >= 15 ? 'var(--down-color)' : Math.abs(curMdd) >= 10 ? 'var(--warn-color)' : 'var(--up-color)';

    if (mddWrap) {
      mddWrap.innerHTML = `
        <div class="mdd-gauge-row">
          <span style="font-weight:700;color:var(--text-secondary);">🛡️ 고점 대비 현재 낙폭(MDD): <strong style="color:${mddColor};">${curMdd.toFixed(2)}%</strong></span>
          <div class="progress-track" title="포트폴리오 MDD 경고선(${warnMdd}%) 대비 현재 낙폭">
            <div class="progress-fill" style="inline-size:${mddRatio}%;background:${mddColor};"></div>
          </div>
          <span style="color:var(--text-secondary);font-size:0.72rem;">경고선 ${warnMdd}% (1Y 최대 ${eq.max_mdd_1y_pct}%)</span>
        </div>
      `;
    }
  }

  function renderAllocationAndHeatmap() {
    const s = state.data.portfolio_summary;
    const segments = [
      { label: '배당 코어 (SCHD)', pct: Number(s.schd_weight_pct || 0), color: '#38bdf8' },
      { label: '지수 코어 (VOO·QQQM)', pct: Number(s.index_etf_weight_pct || 0), color: '#10b981' },
      { label: '성장 개별주 (Satellite)', pct: Number(s.satellite_weight_pct || 0), color: '#f59e0b' },
      { label: 'USD 외화 예수금', pct: Number(s.cash_weight_pct || 0), color: '#94a3b8' }
    ];

    const r = 56;
    const c = 2 * Math.PI * r;
    let offset = 0;
    const circles = segments
      .map((seg) => {
        const dash = (seg.pct / 100) * c;
        const svgPiece = `<circle cx="75" cy="75" r="${r}" fill="none" stroke="${seg.color}" stroke-width="20" stroke-dasharray="${dash.toFixed(2)} ${(c - dash).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 75 75)"/>`;
        offset += dash;
        return svgPiece;
      })
      .join('');

    document.getElementById('allocDonutWrap').innerHTML = `
      <div class="alloc-wrap">
        <svg viewBox="0 0 150 150" width="150" height="150" role="img" aria-label="자산배분 도넛 차트">
          ${circles}
          <text x="75" y="71" text-anchor="middle" font-size="11" fill="currentColor" opacity="0.65">코어 합산</text>
          <text x="75" y="88" text-anchor="middle" font-size="15" font-weight="800" fill="currentColor">${s.core_weight_pct}%</text>
        </svg>
        <div class="alloc-legend">
          ${segments
            .map(
              (seg) => `
              <div class="alloc-item">
                <span><span class="dot" style="background:${seg.color};"></span>${esc(seg.label)}</span>
                <strong>${seg.pct.toFixed(1)}%</strong>
              </div>
            `
            )
            .join('')}
        </div>
      </div>
    `;

    // Heatmap tiles
    const grid = document.getElementById('heatmapGrid');
    grid.innerHTML = state.data.holdings
      .map((h) => {
        const r1d = Number(h.technicals?.ret_1d_pct || 0);
        const cls = signClass(r1d);
        const tint =
          r1d >= 1.5
            ? 'var(--up-bg)'
            : r1d <= -1.5
            ? 'var(--down-bg)'
            : 'var(--bg-subtle)';
        return `
          <button type="button" class="heat-tile" data-jump-ticker="${esc(h.ticker)}" style="background:${tint};">
            <div class="heat-ticker">
              <span>${esc(h.ticker)}</span>
              <span style="font-size:0.68rem;font-weight:600;color:var(--text-secondary);">${h.is_holding ? `${h.market_weight_pct}%` : '관심'}</span>
            </div>
            <div class="heat-ret ${cls}">${fmtPct(r1d)}</div>
            <div class="heat-sub">${fmtPriceUsd(h.latest_close_usd)} · RSI ${h.technicals?.rsi14 ?? '-'}</div>
          </button>
        `;
      })
      .join('');

    grid.querySelectorAll('[data-jump-ticker]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedTicker = btn.dataset.jumpTicker;
        state.holdingRoleFilter = 'ALL';
        switchTab('holdings');
        renderHoldingsTab();
      });
    });
  }

  // TAB 2: Holdings Comparison Table & Interactive Detail Panel
  function computeEffectiveDecision(h) {
    const satCfg = state.userAlertsConfig?.rules?.satellite_stock || {};
    const coreCfg = state.userAlertsConfig?.rules?.core_etf || {};
    const warnPct = Number(satCfg.cost_loss_warning_pct ?? -12);
    const stopPct = Number(satCfg.cost_loss_hard_stop_pct ?? -15);
    const rsiBuy = Number(coreCfg.rsi_oversold_watch ?? 40);

    let label = h.decision.action_label;
    let tone = h.decision.badge_tone;

    if (h.is_holding && !h.is_core) {
      if (h.unrealized_return_pct <= stopPct && h.ticker !== 'RKLB' && h.ticker !== 'IREN') {
        label = `🔴 손절검토(${stopPct}%) 도달`;
        tone = 'danger';
      } else if (h.unrealized_return_pct <= warnPct && h.ticker !== 'RKLB' && h.ticker !== 'IREN') {
        label = `🟡 손절주의(${warnPct}%) 접근`;
        tone = 'warning';
      }
    } else if (h.is_core && h.technicals?.rsi14 <= rsiBuy) {
      label = '🟢 분할 매수 적기 (RSI 과매도)';
      tone = 'buy';
    }
    return { label, tone };
  }

  function renderHoldingsTab() {
    const all = state.data.holdings || [];
    const filtered = all.filter((h) => {
      if (state.holdingRoleFilter === 'CORE') return h.is_core && h.is_holding;
      if (state.holdingRoleFilter === 'SATELLITE') return h.is_holding && !h.is_core;
      if (state.holdingRoleFilter === 'WATCHLIST') return !h.is_holding;
      return true;
    });

    if (!filtered.some((h) => h.ticker === state.selectedTicker) && filtered[0]) {
      state.selectedTicker = filtered[0].ticker;
    }

    document.querySelectorAll('#holdingRoleFilter .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.role === state.holdingRoleFilter);
    });

    // Render iPhone 15 Pro Toss-style compact stock cards
    const mobCards = document.getElementById('mobileHoldingsCards');
    if (mobCards) {
      mobCards.innerHTML = filtered
        .map((h) => {
          const t = h.technicals || {};
          const { label, tone } = computeEffectiveDecision(h);
          return `
            <button type="button" class="mob-stock-card ${h.ticker === state.selectedTicker ? 'active' : ''}" data-mob-ticker="${esc(h.ticker)}">
              <div class="mob-stock-row1">
                <div>
                  <div style="display:flex;align-items:center;gap:0.35rem;">
                    <strong style="font-size:1rem;">${esc(h.ticker)}</strong>
                    <span style="font-size:0.71rem;color:var(--text-secondary);">${h.is_holding ? `${fmtShares(h.quantity)} · 비중 ${h.market_weight_pct}%` : '관심종목'}</span>
                  </div>
                  <div style="font-size:0.72rem;color:var(--text-secondary);margin-block-start:0.08rem;">
                    ${h.is_holding ? `평단 ${fmtPriceUsd(h.avg_cost_usd)} · 평가 ${fmtMoney(h.market_value_usd, { compact: true })}` : `권장 진입 ${fmtPriceUsd(h.levels.buy_zone_low)}~${fmtPriceUsd(h.levels.buy_zone_high)}`}
                  </div>
                </div>
                <div style="text-align:right;">
                  <div style="font-size:0.95rem;font-weight:800;">
                    ${fmtPriceUsd(h.latest_close_usd)}
                    <span class="${signClass(t.ret_1d_pct)}" style="font-size:0.75rem;">${fmtPct(t.ret_1d_pct)}</span>
                  </div>
                  <div class="${signClass(h.unrealized_return_pct)}" style="font-size:0.78rem;font-weight:800;">
                    ${h.is_holding ? `${fmtPct(h.unrealized_return_pct)} (${fmtMoney(h.unrealized_gain_usd, { signed: true, compact: true })})` : `RSI ${t.rsi14 ?? '-'}`}
                  </div>
                </div>
              </div>
              <div class="mob-stock-row2">
                <span class="badge ${esc(tone)}">${esc(label)}</span>
                <span style="font-size:0.71rem;color:var(--accent);font-weight:700;white-space:nowrap;flex-shrink:0;">상세 →</span>
              </div>
            </button>
          `;
        })
        .join('');

      mobCards.querySelectorAll('[data-mob-ticker]').forEach((cardBtn) => {
        cardBtn.addEventListener('click', () => {
          state.selectedTicker = cardBtn.dataset.mobTicker;
          renderHoldingsTab();
          document.getElementById('holdingDetailWrapper')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
      });
    }

    // Render 1-Tap Quick Ticker Pill Strip above Detail Panel
    const strip = document.getElementById('quickTickerStrip');
    if (strip) {
      strip.innerHTML = filtered
        .map(
          (h) => `
          <button type="button" class="ticker-pill ${h.ticker === state.selectedTicker ? 'active' : ''}" data-pill-ticker="${esc(h.ticker)}">
            ${esc(h.ticker)}
          </button>
        `
        )
        .join('');
      strip.querySelectorAll('[data-pill-ticker]').forEach((pb) => {
        pb.addEventListener('click', () => {
          state.selectedTicker = pb.dataset.pillTicker;
          renderHoldingsTab();
        });
      });
    }

    const tbody = document.getElementById('holdingsTableBody');
    tbody.innerHTML = filtered
      .map((h) => {
        const t = h.technicals || {};
        const { label, tone } = computeEffectiveDecision(h);
        const low = Math.min(t.low_52w || h.latest_close_usd * 0.8, h.levels.buy_zone_low || h.latest_close_usd);
        const high = Math.max(t.high_52w || h.latest_close_usd * 1.2, h.latest_close_usd);
        const span = Math.max(0.01, high - low);
        const pos = (v) => Math.max(3, Math.min(97, ((v - low) / span) * 100));
        const bzL = pos(h.levels.buy_zone_low || low);
        const bzW = Math.max(5, pos(h.levels.buy_zone_high || low) - bzL);
        const curP = pos(h.latest_close_usd);

        return `
          <tr data-row-ticker="${esc(h.ticker)}" class="${h.ticker === state.selectedTicker ? 'selected-row' : ''}">
            <th scope="row">
              <div style="display:flex;align-items:center;gap:0.4rem;">
                <span style="font-size:0.92rem;">${esc(h.ticker)}</span>
                ${h.cost_cap_exceeded ? `<span title="개별주 원가 5% 캡 초과" style="font-size:0.72rem;">🔒</span>` : ''}
              </div>
              <div style="font-size:0.69rem;color:var(--text-secondary);font-weight:600;">
                ${h.is_holding ? `${fmtShares(h.quantity)} · ${esc(h.theme)}` : `관심종목 · ${esc(h.theme)}`}
              </div>
            </th>
            <td data-label="현재가 (1일)">
              <div style="font-weight:800;">${fmtPriceUsd(h.latest_close_usd)}</div>
              <div class="${signClass(t.ret_1d_pct)}" style="font-size:0.74rem;font-weight:700;">${fmtPct(t.ret_1d_pct)}</div>
            </td>
            <td data-label="평단 · 총손익">
              ${
                h.is_holding
                  ? `<div style="font-weight:700;" class="${signClass(h.unrealized_return_pct)}">${fmtPct(h.unrealized_return_pct)} (${fmtMoney(h.unrealized_gain_usd, { signed: true, compact: true })})</div>
                     <div style="font-size:0.71rem;color:var(--text-secondary);">평단 ${fmtPriceUsd(h.avg_cost_usd)}</div>`
                  : `<span style="color:var(--text-secondary);font-size:0.75rem;">미보유</span>`
              }
            </td>
            <td data-label="비중">
              ${
                h.is_holding
                  ? `<div style="font-weight:700;">${h.market_weight_pct}%</div>
                     <div style="font-size:0.7rem;color:var(--text-secondary);">원가 ${h.cost_weight_pct}%</div>`
                  : `<span style="color:var(--text-secondary);">-</span>`
              }
            </td>
            <td data-label="52주 타점 위치">
              <div class="mini-ruler" title="초록 구간: 권장 매수대 (${fmtPriceUsd(h.levels.buy_zone_low)}~${fmtPriceUsd(h.levels.buy_zone_high)})">
                <div class="mini-ruler-zone" style="inset-inline-start:${bzL}%;inline-size:${bzW}%;"></div>
                <div class="mini-ruler-dot" style="inset-inline-start:${curP}%;"></div>
              </div>
              <div style="font-size:0.68rem;color:var(--text-secondary);margin-block-start:0.18rem;">RSI ${t.rsi14 ?? '-'}</div>
            </td>
            <td data-label="운용 상태">
              <span class="badge ${esc(tone)}">${esc(label)}</span>
            </td>
          </tr>
        `;
      })
      .join('');

    tbody.querySelectorAll('tr[data-row-ticker]').forEach((tr) => {
      tr.addEventListener('click', () => {
        state.selectedTicker = tr.dataset.rowTicker;
        renderHoldingsTab();
        if (window.innerWidth <= 1060) {
          document.getElementById('holdingDetailPanel')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      });
    });

    renderSelectedHoldingDetail();
    renderBiotechAccordion();
  }

  function renderSelectedHoldingDetail() {
    const panel = document.getElementById('holdingDetailPanel');
    const h = (state.data.holdings || []).find((x) => x.ticker === state.selectedTicker) || state.data.holdings[0];
    if (!panel || !h) return;

    const t = h.technicals || {};
    const ep = h.execution_plan || {};
    const { label, tone } = computeEffectiveDecision(h);
    const series = (h.chart_series || []).slice(-state.stockChartDays);

    panel.innerHTML = `
      <div class="card-header">
        <div>
          <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:wrap;">
            <h3 style="font-size:1.22rem;font-weight:900;">${esc(h.ticker)}</h3>
            <span class="badge">${esc(h.role)}</span>
            <span class="badge ${esc(tone)}">${esc(label)}</span>
          </div>
          <div style="font-size:0.78rem;color:var(--text-secondary);margin-block-start:0.15rem;">
            ${
              h.is_holding
                ? `보유 ${fmtShares(h.quantity)} · 평단 ${fmtPriceUsd(h.avg_cost_usd)} · 평가 ${fmtMoney(h.market_value_usd)} (비중 ${h.market_weight_pct}%)`
                : `관심종목 모니터링 · 권장 진입대 ${fmtPriceUsd(h.levels.buy_zone_low)} ~ ${fmtPriceUsd(h.levels.buy_zone_high)}`
            }
          </div>
        </div>
        ${
          state.isLocalAdmin
            ? `<button type="button" class="btn btn-sm btn-primary" id="detailRecordTradeBtn">📝 체결 입력</button>`
            : ''
        }
      </div>

      <div class="mini-kpis-row">
        <div class="mini-kpi">
          <div class="mini-kpi-label">현재가 (1일)</div>
          <div class="mini-kpi-val">${fmtPriceUsd(h.latest_close_usd)} <span class="${signClass(t.ret_1d_pct)}" style="font-size:0.76rem;">${fmtPct(t.ret_1d_pct)}</span></div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">평단 대비 수익</div>
          <div class="mini-kpi-val ${signClass(h.unrealized_return_pct)}">${h.is_holding ? `${fmtPct(h.unrealized_return_pct)} (${fmtMoney(h.unrealized_gain_usd, { signed: true, compact: true })})` : '미보유'}</div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">RSI(14) · 50일선</div>
          <div class="mini-kpi-val">RSI ${t.rsi14 ?? '-'} · <span style="font-size:0.78rem;">$${t.sma50 ?? '-'}</span></div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">방어/목표선 여유</div>
          <div class="mini-kpi-val">${fmtPriceUsd(h.levels.active_guard_price)} <span style="font-size:0.74rem;color:var(--text-secondary);">(${fmtPct(h.levels.distance_to_guard_pct)})</span></div>
        </div>
      </div>

      <!-- Interactive Stock Price + Buy Zone + Avg Cost + Guard Overlay Chart -->
      <div class="chart-stage">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.4rem;margin-block-end:0.35rem;">
          <div class="chart-tooltip" id="stockDetailTooltip" style="margin:0;"></div>
          <div class="seg-group" id="stockRangeGroup">
            <button type="button" class="seg-btn ${state.stockChartDays === 22 ? 'active' : ''}" data-sdays="22">1M</button>
            <button type="button" class="seg-btn ${state.stockChartDays === 65 ? 'active' : ''}" data-sdays="65">3M</button>
            <button type="button" class="seg-btn ${state.stockChartDays === 130 ? 'active' : ''}" data-sdays="130">6M</button>
            <button type="button" class="seg-btn ${state.stockChartDays === 252 ? 'active' : ''}" data-sdays="252">1Y</button>
          </div>
        </div>
        <div id="stockDetailSvgWrap"></div>
        <div style="display:flex;flex-wrap:wrap;gap:0.75rem;font-size:0.71rem;color:var(--text-secondary);margin-block-start:0.3rem;">
          <span>🟩 초록 밴드: 권장 매수대 ($${h.levels.buy_zone_low}~$${h.levels.buy_zone_high})</span>
          ${h.avg_cost_usd > 0 ? `<span>⬜ 회색 점선: 내 평단 ($${h.avg_cost_usd.toFixed(2)})</span>` : ''}
          ${h.levels.active_guard_price ? `<span>🟧 주황 점선: 방어선 ($${h.levels.active_guard_price})</span>` : ''}
          <span style="color:#38bdf8;">━ 하늘색: 50일선</span>
        </div>
      </div>

      <!-- Samsung Securities 2-Step Concrete Execution Plan -->
      <div class="exec-plan-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;font-size:0.8rem;font-weight:800;">
          <span>📌 삼성증권 2단계 실전 주문 타점 (지정가 / LOC)</span>
          <span class="badge ${ep.buy_locked ? 'warning' : 'buy'}">${ep.buy_locked ? '🔒 추매 잠금' : '✅ 예산 연동'}</span>
        </div>
        <div style="font-size:0.78rem;color:var(--text-secondary);">${esc(h.breakdown_diagnosis?.badge)} — ${esc(h.breakdown_diagnosis?.detail)}</div>
        <div class="exec-step">
          <div style="font-size:0.71rem;color:var(--text-secondary);">${esc(ep.step1_label)}</div>
          <div style="font-size:0.83rem;font-weight:700;">${esc(ep.step1_action)}</div>
        </div>
        <div class="exec-step" style="border-inline-start-color:var(--warn-color);">
          <div style="font-size:0.71rem;color:var(--text-secondary);">${esc(ep.step2_label)}</div>
          <div style="font-size:0.81rem;font-weight:600;">${esc(ep.step2_action)}</div>
        </div>
      </div>

      <!-- Per-Stock News Intelligence -->
      ${
        h.news
          ? `
        <div class="news-box">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;">
            <span class="badge accumulate">📰 종목 맞춤 최신 뉴스 · ${esc(h.news.badge_text || '')}</span>
            ${h.news.url ? `<a href="${esc(h.news.url)}" target="_blank" rel="noopener" style="font-size:0.74rem;color:var(--accent);font-weight:700;">원문 보기 ↗</a>` : ''}
          </div>
          <div style="font-size:0.85rem;font-weight:800;">${esc(h.news.headline)}</div>
          <div style="font-size:0.78rem;color:var(--text-secondary);">${esc(h.news.summary)}</div>
          <div style="font-size:0.78rem;font-weight:700;color:var(--accent);">🎯 ${esc(h.news.portfolio_impact)}</div>
        </div>
      `
          : ''
      }

      <!-- What-If Quantity & 5% Cost Cap Simulator -->
      <div class="exec-plan-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
          <strong style="font-size:0.82rem;">🧮 매수/축소 What-If 평단 · 5% 원가캡 시뮬레이터</strong>
          <span id="simDeltaLabel" class="badge buy">+1주</span>
        </div>
        <input type="range" id="simQtySlider" min="${-Math.min(100, h.quantity || 0)}" max="40" value="1" aria-label="시뮬레이션 수량 조절">
        <div id="simOutputText" style="font-size:0.78rem;color:var(--text-secondary);"></div>
      </div>
    `;

    // Bind timeframe buttons
    panel.querySelectorAll('#stockRangeGroup [data-sdays]').forEach((b) => {
      b.addEventListener('click', () => {
        state.stockChartDays = Number(b.dataset.sdays);
        renderSelectedHoldingDetail();
      });
    });

    // Jump to Admin trade form prefilled
    document.getElementById('detailRecordTradeBtn')?.addEventListener('click', () => {
      switchTab('briefing');
      const sel = document.getElementById('admTradeTicker');
      const pr = document.getElementById('admTradePrice');
      if (sel) sel.value = h.ticker;
      if (pr) pr.value = h.latest_close_usd;
      document.getElementById('adminConsoleCard')?.scrollIntoView({ behavior: 'smooth' });
    });

    // Draw interactive stock SVG chart
    drawInteractiveStockSvg(h, series);

    // Bind What-If Simulator
    const slider = document.getElementById('simQtySlider');
    const lbl = document.getElementById('simDeltaLabel');
    const out = document.getElementById('simOutputText');
    const updateSim = () => {
      const dq = Number(slider.value);
      const price = h.latest_close_usd;
      const deltaUsd = dq * price;
      const newQty = Math.max(0, h.quantity + dq);
      const newCost =
        dq >= 0
          ? h.cost_basis_usd + deltaUsd
          : h.quantity > 0
          ? h.cost_basis_usd * (newQty / h.quantity)
          : 0;
      const newAvg = newQty > 0 ? newCost / newQty : 0;
      const portVal = state.data.portfolio_summary.portfolio_value_usd;
      const cashVal = state.data.portfolio_summary.broker_cash_usd - deltaUsd;
      const newCostW = portVal > 0 ? (newCost / portVal) * 100 : 0;
      const capExceeded = !h.is_core && newCostW > 5.0;

      lbl.textContent = `${dq >= 0 ? '+' : ''}${dq}주 (${fmtMoney(Math.abs(deltaUsd), { compact: true })})`;
      out.innerHTML = `
        • 변동 후 수량 <strong>${fmtShares(newQty)}</strong> · 예상 평단가 <strong>${fmtPriceUsd(newAvg)}</strong><br>
        • 원가 비중: <strong class="${capExceeded ? 'neg' : 'pos'}">${newCostW.toFixed(2)}% ${capExceeded ? '(⚠️ 개별주 5% 원가상한 초과)' : '(✅ 리스크 상한 이내)'}</strong> · 잔여 예수금 <strong>${fmtMoney(cashVal)}</strong>
      `;
    };
    slider?.addEventListener('input', updateSim);
    updateSim();
  }

  function drawInteractiveStockSvg(h, series) {
    const wrap = document.getElementById('stockDetailSvgWrap');
    const tip = document.getElementById('stockDetailTooltip');
    if (!wrap || series.length < 2) return;

    const W = 540;
    const H = 185;
    const padL = 44;
    const padR = 12;
    const padT = 14;
    const padB = 24;

    const prices = series.flatMap((d) => [d.close, d.sma50].filter((v) => v != null));
    if (h.avg_cost_usd > 0) prices.push(h.avg_cost_usd);
    if (h.levels.active_guard_price > 0) prices.push(h.levels.active_guard_price);
    if (h.levels.buy_zone_low > 0) prices.push(h.levels.buy_zone_low, h.levels.buy_zone_high);

    const minP = Math.min(...prices) * 0.975;
    const maxP = Math.max(...prices) * 1.025;
    const span = Math.max(0.01, maxP - minP);

    const toX = (i) => padL + (i / (series.length - 1)) * (W - padL - padR);
    const toY = (p) => padT + (1 - (p - minP) / span) * (H - padT - padB);

    const closePts = series.map((d, i) => `${toX(i).toFixed(1)},${toY(d.close).toFixed(1)}`).join(' ');
    const sma50Pts = series
      .map((d, i) => (d.sma50 != null ? `${toX(i).toFixed(1)},${toY(d.sma50).toFixed(1)}` : null))
      .filter(Boolean)
      .join(' ');

    const bzTop = toY(Math.min(maxP, Math.max(minP, h.levels.buy_zone_high || minP)));
    const bzBot = toY(Math.min(maxP, Math.max(minP, h.levels.buy_zone_low || minP)));
    const bzH = Math.max(2, Math.abs(bzBot - bzTop));

    const costY = h.avg_cost_usd > 0 ? toY(h.avg_cost_usd) : null;
    const guardY = h.levels.active_guard_price > 0 ? toY(h.levels.active_guard_price) : null;
    const lineColor = h.unrealized_return_pct >= 0 || !h.is_holding ? 'var(--up-color)' : 'var(--down-color)';

    const last = series.at(-1);
    const updateTip = (pt) => {
      if (!tip || !pt) return;
      tip.innerHTML = `
        <span><strong>${esc(pt.date)}</strong></span>
        <span>종가 <strong>$${pt.close.toFixed(2)}</strong></span>
        <span>RSI <strong>${pt.rsi14 ?? '-'}</strong></span>
        ${pt.sma50 ? `<span style="color:#38bdf8;">50일선 $${pt.sma50.toFixed(2)}</span>` : ''}
      `;
    };
    updateTip(last);

    wrap.innerHTML = `
      <svg id="stockInteractiveSvg" viewBox="0 0 ${W} ${H}" width="100%" height="185" role="img" aria-label="${esc(h.ticker)} 가격 및 타점 차트" style="touch-action:pan-y;">
        <rect x="${padL}" y="${Math.min(bzTop, bzBot).toFixed(1)}" width="${W - padL - padR}" height="${bzH.toFixed(1)}" fill="#10b981" fill-opacity="0.13"/>
        ${costY != null ? `<line x1="${padL}" y1="${costY.toFixed(1)}" x2="${W - padR}" y2="${costY.toFixed(1)}" stroke="#94a3b8" stroke-width="1.3" stroke-dasharray="4,4"/>` : ''}
        ${guardY != null ? `<line x1="${padL}" y1="${guardY.toFixed(1)}" x2="${W - padR}" y2="${guardY.toFixed(1)}" stroke="#f59e0b" stroke-width="1.3" stroke-dasharray="3,3"/>` : ''}
        ${sma50Pts ? `<polyline fill="none" stroke="#38bdf8" stroke-width="1.5" opacity="0.85" points="${sma50Pts}"/>` : ''}
        <polyline fill="none" stroke="${lineColor}" stroke-width="2.4" points="${closePts}"/>

        <line id="stCross" x1="${toX(series.length - 1)}" y1="${padT}" x2="${toX(series.length - 1)}" y2="${H - padB}" stroke="currentColor" stroke-opacity="0.28"/>
        <circle id="stDot" cx="${toX(series.length - 1)}" cy="${toY(last.close)}" r="4.2" fill="${lineColor}"/>

        <text x="${padL - 5}" y="${padT + 8}" text-anchor="end" font-size="9.5" fill="currentColor" opacity="0.55">$${maxP.toFixed(0)}</text>
        <text x="${padL - 5}" y="${H - padB}" text-anchor="end" font-size="9.5" fill="currentColor" opacity="0.55">$${minP.toFixed(0)}</text>
        <text x="${padL}" y="${H - 6}" font-size="9.5" fill="currentColor" opacity="0.55">${esc(series[0].date)}</text>
        <text x="${W - padR}" y="${H - 6}" text-anchor="end" font-size="9.5" fill="currentColor" opacity="0.55">${esc(last.date)}</text>
      </svg>
    `;

    const svgEl = document.getElementById('stockInteractiveSvg');
    const cross = document.getElementById('stCross');
    const dot = document.getElementById('stDot');
    svgEl.addEventListener('pointermove', (e) => {
      const rect = svgEl.getBoundingClientRect();
      const relX = ((e.clientX - rect.left) / Math.max(1, rect.width)) * W;
      const ratio = Math.max(0, Math.min(1, (relX - padL) / (W - padL - padR)));
      const idx = Math.round(ratio * (series.length - 1));
      const pt = series[idx];
      if (!pt) return;
      const cx = toX(idx);
      cross.setAttribute('x1', cx);
      cross.setAttribute('x2', cx);
      dot.setAttribute('cx', cx);
      dot.setAttribute('cy', toY(pt.close));
      updateTip(pt);
    });
  }

  function renderBiotechAccordion() {
    const bio = state.data?.biotech_watchlist;
    const items = bio?.items || [];
    document.getElementById('biotechCountLabel').textContent = String(items.length);
    const wrap = document.getElementById('biotechListWrap');
    if (!wrap) return;

    wrap.innerHTML = `
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:0.75rem;">
        ${items
          .map(
            (b) => `
          <div class="exec-plan-box">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <div>
                <strong style="font-size:0.95rem;">${esc(b.ticker)}</strong>
                <span style="font-size:0.75rem;color:var(--text-secondary);margin-inline-start:0.35rem;">${esc(b.company)}</span>
              </div>
              <div style="text-align:right;">
                <strong>${b.latest_close_usd ? fmtPriceUsd(b.latest_close_usd) : '-'}</strong>
                ${b.ret_1d_pct != null ? `<span class="${signClass(b.ret_1d_pct)}" style="font-size:0.75rem;font-weight:700;margin-inline-start:0.25rem;">${fmtPct(b.ret_1d_pct)}</span>` : ''}
              </div>
            </div>
            <div style="font-size:0.75rem;color:var(--accent);font-weight:700;">${esc(b.focus)}</div>
            <div style="font-size:0.75rem;color:var(--text-secondary);">${esc(b.rationale)}</div>
            <div style="display:flex;justify-content:space-between;align-items:center;font-size:0.72rem;color:var(--text-secondary);">
              <span>RSI ${b.rsi14 ?? '-'} · 52주 $${b.low_52w ?? '-'}~$${b.high_52w ?? '-'}</span>
              ${b.official_urls?.[0] ? `<a href="${esc(b.official_urls[0])}" target="_blank" rel="noopener" style="color:var(--accent);font-weight:700;">공식 IR/임상 ↗</a>` : ''}
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    `;
  }

  // TAB 3: After-Tax Dividends & DCA Cashflow Tracker
  function renderCashflowTab() {
    const div = state.data.dividend_tracker || {};
    const dca = state.data.dca_tracker || {};
    const s = state.data.portfolio_summary;

    document.getElementById('dividendSummaryCard').innerHTML = `
      <div class="card-header">
        <div>
          <div class="card-eyebrow">AFTER-TAX DIVIDEND CASHFLOW (15% US WITHHOLDING DEDUCTED)</div>
          <h2 class="card-title">💵 세후 배당 현금흐름 요약 (미국 배당세 15% 차감 실수령 기준)</h2>
        </div>
      </div>
      <div class="mini-kpis-row">
        <div class="mini-kpi">
          <div class="mini-kpi-label">연간 예상 실수령 배당금 (세후)</div>
          <div class="mini-kpi-val pos">${fmtMoney(div.annual_net_usd)}</div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">월평균 세후 현금흐름</div>
          <div class="mini-kpi-val">${fmtMoney(div.monthly_avg_net_usd)} / 월</div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">분기 평균 실수령액 (3·6·9·12월)</div>
          <div class="mini-kpi-val">${fmtMoney(div.quarterly_avg_net_usd)} / 분기</div>
        </div>
        <div class="mini-kpi">
          <div class="mini-kpi-label">투자원금 대비 세후 배당률 (Net YOC)</div>
          <div class="mini-kpi-val">${div.portfolio_yoc_net_pct}% <span style="font-size:0.72rem;color:var(--text-secondary);">(세전 ${fmtMoney(div.annual_gross_usd)})</span></div>
        </div>
      </div>
    `;

    // 12-Month Calendar Bars + Quarterly Payout Grid + Per-Ticker Table
    const cal = div.monthly_calendar || [];
    const maxNet = Math.max(1, ...cal.map((m) => Number(m.net_usd || 0)));
    const qtrs = [
      { label: '1분기 (3월)', net: (cal[0]?.net_usd || 0) + (cal[1]?.net_usd || 0) + (cal[2]?.net_usd || 0) },
      { label: '2분기 (6월)', net: (cal[3]?.net_usd || 0) + (cal[4]?.net_usd || 0) + (cal[5]?.net_usd || 0) },
      { label: '3분기 (9월)', net: (cal[6]?.net_usd || 0) + (cal[7]?.net_usd || 0) + (cal[8]?.net_usd || 0) },
      { label: '4분기 (12월)', net: (cal[9]?.net_usd || 0) + (cal[10]?.net_usd || 0) + (cal[11]?.net_usd || 0) }
    ];

    document.getElementById('dividendCalendarCard').innerHTML = `
      <div class="card-header">
        <div>
          <div class="card-eyebrow">12-MONTH NET PAYOUT CALENDAR</div>
          <h3 class="card-title">📅 분기·월별 예상 세후 배당금</h3>
        </div>
      </div>
      <div class="qtr-grid">
        ${qtrs
          .map(
            (q) => `
          <div class="mini-kpi">
            <div class="mini-kpi-label">${esc(q.label)}</div>
            <div class="mini-kpi-val pos">${fmtMoney(q.net)}</div>
          </div>
        `
          )
          .join('')}
      </div>
      <div class="div-bars-grid">
        ${cal
          .map((m) => {
            const hPct = m.net_usd > 0 ? Math.max(12, (m.net_usd / maxNet) * 100) : 4;
            const tipItems = (m.items || []).map((it) => `${it.ticker}: 세후 $${it.net_usd}`).join(', ');
            return `
            <div class="div-bar-col" title="${esc(m.label)} ${tipItems || '배당 없음'}">
              <span class="div-bar-val">${m.net_usd > 0 ? fmtMoney(m.net_usd, { compact: true }) : ''}</span>
              <div class="div-bar-fill ${m.net_usd > 0 ? '' : 'empty'}" style="block-size:${hPct}%;"></div>
              <span class="div-bar-month">${m.month}월</span>
            </div>
          `;
          })
          .join('')}
      </div>
      <div style="display:flex;flex-direction:column;gap:0.45rem;margin-block-start:0.35rem;">
        ${(div.by_ticker || [])
          .map(
            (bt) => `
          <div class="alloc-item">
            <div>
              <strong>${esc(bt.ticker)}</strong>
              <span style="font-size:0.74rem;color:var(--text-secondary);margin-inline-start:0.35rem;">
                ${fmtShares(bt.quantity)} · 시가배당률 ${bt.current_yield_pct}% (내 평단 YOC ${bt.yoc_pct}%)
              </span>
            </div>
            <div style="text-align:right;">
              <strong class="pos">세후 ${fmtMoney(bt.annual_net_usd)}/년</strong>
              <div style="font-size:0.7rem;color:var(--text-secondary);">주당 연 $${bt.ttm_dps_usd}</div>
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    `;

    // DCA Index Target 20% Tracker
    document.getElementById('dcaTrackerCard').innerHTML = `
      <div class="card-header">
        <div>
          <div class="card-eyebrow">MONTHLY $1,500 DCA &amp; 20% INDEX TARGET</div>
          <h3 class="card-title">🎯 매월 15~16일 지수 코어 확충 트래커</h3>
        </div>
      </div>
      <div class="fx-decomp-box">
        <div style="display:flex;justify-content:space-between;font-size:0.8rem;font-weight:700;">
          <span>지수 코어(VOO+QQQM) 비중: <strong>${dca.current_index_weight_pct}%</strong></span>
          <span>목표: <strong>${dca.target_index_weight_pct}%</strong> (달성률 ${dca.progress_pct}%)</span>
        </div>
        <div class="progress-track" style="block-size:11px;">
          <div class="progress-fill" style="inline-size:${dca.progress_pct}%;"></div>
        </div>
        <div style="font-size:0.75rem;color:var(--text-secondary);">
          목표 금액까지 <strong>${fmtMoney(dca.gap_to_target_usd)}</strong> 남음 · 월 ${fmtMoney(dca.monthly_total_dca_usd)} 적립 시 약 <strong>${dca.estimated_months_remaining}개월</strong> 소요
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:0.55rem;">
        ${(dca.rows || [])
          .map(
            (r) => `
          <div class="exec-step">
            <div style="display:flex;justify-content:space-between;font-size:0.82rem;font-weight:800;">
              <span>${esc(r.ticker)} (월 배정 ${fmtMoney(r.monthly_budget_usd)})</span>
              <span class="pos">온주 ${r.whole_shares}주 주문</span>
            </div>
            <div style="font-size:0.75rem;color:var(--text-secondary);margin-block-start:0.15rem;">
              현재가 ${fmtPriceUsd(r.latest_close_usd)} 기준 예상 체결 ${fmtMoney(r.estimated_spend_usd)} + 잔여 이월 <strong>${fmtMoney(r.carryover_usd)}</strong>
            </div>
          </div>
        `
          )
          .join('')}
      </div>
    `;

    // 3 Capital Deployment Buckets
    document.getElementById('cashBucketsCard').innerHTML = `
      <div class="card-header">
        <div>
          <div class="card-eyebrow">3-BUCKET DEPLOYABLE LIQUIDITY POOL</div>
          <h3 class="card-title">🏦 통합 가용 실탄 3대 버킷 (${fmtMoney(s.total_deployable_cash_pool_usd)} = USD 예수금 ${fmtMoney(s.broker_cash_usd)} + 바트화 환전예정 ${fmtMoney(s.thb_conversion_usd)})</h3>
        </div>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:0.85rem;">
        ${(dca.buckets || [])
          .map(
            (b) => `
          <div class="exec-plan-box">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong style="font-size:0.88rem;">${esc(b.label)}</strong>
              <span class="badge accumulate">${b.pool_share_pct}%</span>
            </div>
            <div style="font-size:1.25rem;font-weight:900;">${fmtMoney(b.allocated_usd)}</div>
            <div style="font-size:0.76rem;color:var(--text-secondary);">${esc(b.note)}</div>
          </div>
        `
          )
          .join('')}
      </div>
    `;
  }

  // TAB 4: Briefing, News, 7 Portrait Cards & MacBook 1-Click Admin Console
  function renderBriefingAndAdminTab() {
    const d = state.data;
    const adminCard = document.getElementById('adminConsoleCard');

    if (state.isLocalAdmin) {
      const watchTickers = d.holdings.filter((h) => !h.is_holding).map((h) => h.ticker);
      const allKnownTickers = d.holdings.map((h) => h.ticker);

      adminCard.innerHTML = `
        <div class="card-header">
          <div>
            <div class="card-eyebrow">MACBOOK LOCAL 1-CLICK ADMIN CONSOLE</div>
            <h2 class="card-title">⚡ 맥북 원클릭 매매 · 예수금 · 관심종목 관리 &amp; 아이폰 웹 동기화</h2>
          </div>
          <div style="display:flex;flex-wrap:wrap;gap:0.45rem;">
            <button type="button" class="btn btn-sm" id="admRefreshEodBtn">🔄 종가·뉴스 캐시 전체 갱신</button>
            <button type="button" class="btn btn-sm btn-primary" id="admSyncPwaBtn">☁️ 아이폰 웹(Pages) 암호화 배포</button>
          </div>
        </div>

        <div class="bento-grid">
          <!-- 1) 1-Click Trade Recorder -->
          <form class="exec-plan-box col-6" id="admTradeForm">
            <strong style="font-size:0.86rem;">📝 삼성증권 매수·매도 체결 원클릭 반영 (신규 티커 입력 가능)</strong>
            <div class="form-grid">
              <div class="field">
                <label for="admTradeSide">매매 구분</label>
                <select id="admTradeSide">
                  <option value="BUY">매수 (BUY)</option>
                  <option value="SELL">매도 (SELL)</option>
                </select>
              </div>
              <div class="field">
                <label for="admTradeTicker">티커 (직접 입력 가능)</label>
                <input type="text" id="admTradeTicker" list="knownTickersList" value="QQQM" placeholder="예: QQQM, SPCX, NVDA" required>
                <datalist id="knownTickersList">
                  ${allKnownTickers.map((tk) => `<option value="${esc(tk)}"></option>`).join('')}
                </datalist>
              </div>
              <div class="field">
                <label for="admTradeQty">체결 수량 (주)</label>
                <input type="number" id="admTradeQty" min="0.0001" step="any" value="1" required>
              </div>
              <div class="field">
                <label for="admTradePrice">체결 단가 (USD $)</label>
                <input type="number" id="admTradePrice" min="0.01" step="0.01" value="${d.holdings.find((h) => h.ticker === 'QQQM')?.latest_close_usd || 260}" required>
              </div>
            </div>
            <div class="form-grid">
              <div class="field">
                <label for="admTradeRole">신규 편입 시 역할 구분</label>
                <select id="admTradeRole">
                  <option value="Satellite-Growth">Satellite-Growth (개별 성장주)</option>
                  <option value="Satellite-Speculative">Satellite-Speculative (위성 테마주)</option>
                  <option value="Core-Growth">Core-Growth (코어 지수 ETF)</option>
                  <option value="Core-Income">Core-Income (코어 배당 ETF)</option>
                </select>
              </div>
              <div class="field">
                <label for="admTradeNote">매매 한 줄 메모 (선택)</label>
                <input type="text" id="admTradeNote" placeholder="예: 12월 정기 적립 매수">
              </div>
            </div>
            <button type="submit" class="btn btn-primary" id="admTradeSubmitBtn">✅ 체결 즉시 저장 및 대시보드 갱신</button>
          </form>

          <!-- 2) Cash / THB Liquidity & Watchlist Manager -->
          <div class="exec-plan-box col-6" style="justify-content:space-between;">
            <form id="admCashForm" style="display:flex;flex-direction:column;gap:0.6rem;">
              <strong style="font-size:0.86rem;">💵 예수금 · 태국 바트화 · 월 적립액 수정</strong>
              <div class="form-grid">
                <div class="field">
                  <label for="admCashUsd">삼성증권 USD 예수금 ($)</label>
                  <input type="number" step="0.01" id="admCashUsd" value="${d.portfolio_summary.broker_cash_usd}">
                </div>
                <div class="field">
                  <label for="admThbTotal">태국 바트 보유총액 (THB)</label>
                  <input type="number" step="100" id="admThbTotal" value="${d.portfolio_summary.thb_cash_total || 123000}">
                </div>
                <div class="field">
                  <label for="admThbConvUsd">환전 예정 바트화 ($ 환산)</label>
                  <input type="number" step="10" id="admThbConvUsd" value="${d.portfolio_summary.thb_conversion_usd}">
                </div>
                <div class="field">
                  <label for="admMonthlyDca">월 총 적립 예산 ($)</label>
                  <input type="number" step="50" id="admMonthlyDca" value="${d.portfolio_summary.monthly_total_dca_usd}">
                </div>
              </div>
              <button type="submit" class="btn">💾 예수금 · 유동성 즉시 저장</button>
            </form>

            <div style="border-block-start:1px solid var(--border-color);padding-block-start:0.65rem;display:flex;flex-direction:column;gap:0.45rem;">
              <strong style="font-size:0.84rem;">👀 핵심 관심종목(Watchlist) 티커 추가 · 삭제</strong>
              <form id="admAddWatchForm" style="display:flex;gap:0.45rem;flex-wrap:wrap;">
                <input type="text" id="admWatchTickerInput" placeholder="티커 입력 (예: NVDA, TSLA)" style="flex:1;padding:0.42rem 0.65rem;border-radius:0.5rem;border:1px solid var(--border-color);background:var(--bg-surface);color:var(--text-primary);" required>
                <button type="submit" class="btn btn-sm btn-primary">+ 관심종목 추가</button>
              </form>
              <div style="display:flex;flex-wrap:wrap;gap:0.4rem;">
                ${
                  watchTickers.length
                    ? watchTickers
                        .map(
                          (tk) => `
                        <span class="badge">
                          ${esc(tk)}
                          <button type="button" data-del-watch="${esc(tk)}" style="border:none;background:transparent;color:inherit;cursor:pointer;font-weight:900;min-inline-size:auto;min-block-size:auto;padding:0 0.15rem;" aria-label="${esc(tk)} 관심종목 삭제">✕</button>
                        </span>
                      `
                        )
                        .join('')
                    : `<span style="font-size:0.75rem;color:var(--text-secondary);">등록된 미보유 관심종목이 없습니다.</span>`
                }
              </div>
            </div>
          </div>
        </div>

        ${
          d.trade_history?.length
            ? `
          <div style="font-size:0.76rem;color:var(--text-secondary);border-block-start:1px solid var(--border-color);padding-block-start:0.6rem;">
            <strong>최근 기록된 체결 내역:</strong>
            ${d.trade_history
              .slice(0, 4)
              .map(
                (tr) =>
                  `<span class="badge" style="margin-inline-start:0.35rem;">${esc((tr.recorded_at || '').slice(0, 10))} ${esc(tr.side)} ${esc(tr.ticker)} ${tr.trade_quantity}주 @ $${tr.trade_price_usd}${tr.note ? ` (${esc(tr.note)})` : ''}</span>`
              )
              .join('')}
          </div>
        `
            : ''
        }
      `;

      bindAdminConsoleActions();
    } else {
      adminCard.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.6rem;">
          <div>
            <div class="card-eyebrow">READ-ONLY MOBILE VIEW</div>
            <div style="font-size:0.9rem;font-weight:800;">📱 아이폰 열람 · 시뮬레이션 전용 모드</div>
            <div style="font-size:0.78rem;color:var(--text-secondary);">
              매수·매도 체결 기록 및 예수금 수정은 맥북 로컬 대시보드(<code>node scripts/serve_dashboard.mjs</code>)에서 원클릭 저장 후 동기화됩니다.
            </div>
          </div>
          <span class="badge accumulate">AES-256 보호됨</span>
        </div>
      `;
    }

    // Macro News
    const macroList = document.getElementById('macroNewsList');
    macroList.innerHTML = (d.news_intelligence?.macro_news || [])
      .map(
        (n) => `
      <div class="news-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;">
          <span class="badge">${esc(n.category)} · ${esc(n.badge_text)}</span>
          ${n.url ? `<a href="${esc(n.url)}" target="_blank" rel="noopener" style="font-size:0.74rem;color:var(--accent);font-weight:700;">원문 ↗</a>` : ''}
        </div>
        <div style="font-size:0.86rem;font-weight:800;">${esc(n.headline)}</div>
        <div style="font-size:0.78rem;color:var(--text-secondary);">${esc(n.summary)}</div>
        <div style="font-size:0.77rem;font-weight:700;color:var(--accent);">🎯 ${esc(n.portfolio_impact)}</div>
      </div>
    `
      )
      .join('');

    // Catalyst Calendar
    const catList = document.getElementById('catalystCalendarList');
    catList.innerHTML = (d.catalyst_calendar || [])
      .map(
        (ev) => `
      <div class="exec-step" style="background:var(--bg-subtle);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
          <strong style="font-size:0.84rem;">[${esc(ev.ticker)}] ${esc(ev.title)}</strong>
          <span class="badge warning">${esc(ev.dday_badge)}</span>
        </div>
        <div style="font-size:0.75rem;color:var(--text-secondary);margin-block-start:0.15rem;">
          ${esc(ev.date)} · ${esc(ev.watch_points)}
        </div>
      </div>
    `
      )
      .join('');

    // 7 Portrait Briefing Cards Gallery (encrypted bundle data-URI aware!)
    const slides = [
      { key: 'card_01_macro_overview', label: '01/07 · 거시 총괄 & 환율착시' },
      { key: 'card_02_cash_and_action', label: '02/07 · 통합 실탄 & 실행수칙' },
      { key: 'card_03_micro_core_etfs', label: '03/07 · 코어 ETF 3종 타점' },
      { key: 'card_04_micro_growth_stocks', label: '04/07 · 성장주 & SPCX 타점' },
      { key: 'card_05_macro_market_news', label: '05/07 · 거시 시황·환율 뉴스' },
      { key: 'card_06_core_etf_and_spcx_news', label: '06/07 · 코어 ETF·SPCX 뉴스' },
      { key: 'card_07_growth_stocks_news', label: '07/07 · 성장주 3종 심층 뉴스' }
    ];

    document.getElementById('cardsDeckGallery').innerHTML = slides
      .map((sl) => {
        const src = state.cardsMap?.[sl.key] || `./cards/${sl.key}.png`;
        return `
        <div class="portrait-card">
          <a href="${src}" target="_blank" rel="noopener">
            <img src="${src}" alt="${esc(sl.label)}" loading="lazy">
          </a>
          <div style="display:flex;justify-content:space-between;align-items:center;font-size:0.73rem;font-weight:700;color:var(--text-secondary);padding:0 0.2rem;">
            <span>${esc(sl.label)}</span>
            <a href="${src}" download="${sl.key}.png" style="color:var(--accent);text-decoration:none;">저장 ⬇</a>
          </div>
        </div>
      `;
      })
      .join('');
  }

  function bindAdminConsoleActions() {
    const tickerInp = document.getElementById('admTradeTicker');
    const priceInp = document.getElementById('admTradePrice');
    tickerInp?.addEventListener('change', () => {
      const found = state.data.holdings.find((h) => h.ticker === tickerInp.value.trim().toUpperCase());
      if (found && priceInp) priceInp.value = found.latest_close_usd;
    });

    const reloadLocalState = async () => {
      const res = await fetch('/api/state');
      if (!res.ok) throw new Error('최신 상태 로드 실패');
      const payload = await res.json();
      state.data = payload.signals;
      state.isLiveOverlay = false;
      renderAll();
    };

    document.getElementById('admTradeForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = document.getElementById('admTradeSubmitBtn');
      btn.disabled = true;
      btn.textContent = '⏳ 체결 반영 중...';
      try {
        const body = {
          side: document.getElementById('admTradeSide').value,
          ticker: document.getElementById('admTradeTicker').value.trim().toUpperCase(),
          quantity: Number(document.getElementById('admTradeQty').value),
          price: Number(document.getElementById('admTradePrice').value),
          role: document.getElementById('admTradeRole').value,
          note: document.getElementById('admTradeNote').value.trim()
        };
        const res = await fetch('/api/record-trade', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        });
        const json = await res.json();
        if (!res.ok || !json.ok) throw new Error(json.error || '체결 저장 실패');
        await reloadLocalState();
        showToast(`✅ ${body.ticker} ${body.side} ${body.quantity}주 체결 반영 완료!`);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = '✅ 체결 즉시 저장 및 대시보드 갱신';
      }
    });

    document.getElementById('admCashForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const body = {
          broker_cash_usd: Number(document.getElementById('admCashUsd').value),
          thb_cash_total: Number(document.getElementById('admThbTotal').value),
          thb_planned_conversion_usd_est: Number(document.getElementById('admThbConvUsd').value),
          monthly_total_dca_usd: Number(document.getElementById('admMonthlyDca').value)
        };
        const res = await fetch('/api/update-cash', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body)
        });
        const json = await res.json();
        if (!res.ok || !json.ok) throw new Error(json.error || '예수금 저장 실패');
        await reloadLocalState();
        showToast('💾 예수금 및 적립 설정이 저장되었습니다.');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('admAddWatchForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const inp = document.getElementById('admWatchTickerInput');
      const tk = inp.value.trim().toUpperCase();
      if (!tk) return;
      showToast(`⏳ ${tk} 시세 다운로드 및 관심종목 추가 중...`);
      try {
        const res = await fetch('/api/manage-watchlist', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'ADD', ticker: tk })
        });
        const json = await res.json();
        if (!res.ok || !json.ok) throw new Error(json.error || '관심종목 추가 실패');
        inp.value = '';
        await reloadLocalState();
        showToast(`✅ ${tk} 관심종목이 추가되었습니다.`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.querySelectorAll('[data-del-watch]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const tk = btn.dataset.delWatch;
        try {
          const res = await fetch('/api/manage-watchlist', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'REMOVE', ticker: tk })
          });
          const json = await res.json();
          if (!res.ok || !json.ok) throw new Error(json.error || '삭제 실패');
          await reloadLocalState();
          showToast(`🗑️ ${tk} 관심종목이 제거되었습니다.`);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    document.getElementById('admRefreshEodBtn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = '⏳ 시세·뉴스·카드 갱신 중...';
      try {
        const res = await fetch('/api/refresh-all', { method: 'POST' });
        const json = await res.json();
        if (!res.ok || !json.ok) throw new Error(json.error || '갱신 실패');
        await reloadLocalState();
        showToast('🔄 최신 종가 캐시·뉴스·7장 카드뉴스 갱신 완료!');
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = '🔄 종가·뉴스 캐시 전체 갱신';
      }
    });

    document.getElementById('admSyncPwaBtn')?.addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = '☁️ 암호화 빌드 & 배포 중...';
      try {
        const res = await fetch('/api/deploy-pwa', { method: 'POST' });
        const json = await res.json();
        if (!res.ok || !json.ok) throw new Error(json.error || '배포 실패');
        showToast(`☁️ 아이폰 웹앱 동기화 완료! (${json.pages_url || 'GitHub Pages'})`);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = '☁️ 아이폰 웹(Pages) 암호화 배포';
      }
    });
  }

  // ==================== NAVIGATION & CONTROLS ====================

  function switchTab(tabId, { focusTab = false } = {}) {
    const valid = ['overview', 'holdings', 'cashflow', 'briefing'];
    if (!valid.includes(tabId)) tabId = 'overview';
    state.activeTab = tabId;
    try {
      localStorage.setItem(STORAGE_KEYS.ACTIVE_TAB, tabId);
    } catch {}

    document.querySelectorAll('[role="tab"][data-tab]').forEach((btn) => {
      const selected = btn.dataset.tab === tabId;
      btn.setAttribute('aria-selected', String(selected));
      btn.setAttribute('tabindex', selected ? '0' : '-1');
      if (selected && focusTab && btn.offsetParent !== null) {
        btn.focus();
      }
    });

    valid.forEach((id) => {
      const panel = document.getElementById(`panel-${id}`);
      if (!panel) return;
      if (id === tabId) {
        panel.removeAttribute('hidden');
        panel.setAttribute('tabindex', '0');
      } else {
        panel.setAttribute('hidden', 'until-found');
        panel.removeAttribute('tabindex');
      }
    });
  }

  function renderAll() {
    if (!state.data) return;
    renderHeaderMeta();
    renderHeroAndActionInbox();
    renderEquityCurveAndMdd();
    renderAllocationAndHeatmap();
    renderHoldingsTab();
    renderCashflowTab();
    renderBriefingAndAdminTab();
  }

  function initGlobalEvents() {
    // Tab clicks & keyboard roving tabindex (ArrowLeft/ArrowRight/Home/End)
    const tabIds = ['overview', 'holdings', 'cashflow', 'briefing'];
    document.querySelectorAll('[role="tab"][data-tab]').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
      btn.addEventListener('keydown', (e) => {
        const curIdx = tabIds.indexOf(state.activeTab);
        let nextIdx = -1;
        if (e.key === 'ArrowRight') nextIdx = (curIdx + 1) % tabIds.length;
        else if (e.key === 'ArrowLeft') nextIdx = (curIdx - 1 + tabIds.length) % tabIds.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabIds.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          switchTab(tabIds[nextIdx], { focusTab: true });
        }
      });
    });

    // hidden="until-found" find-in-page sync
    tabIds.forEach((id) => {
      document.getElementById(`panel-${id}`)?.addEventListener('beforematch', () => {
        switchTab(id);
      });
    });

    // Currency switch
    document.querySelectorAll('#currencyToggleGroup [data-currency]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.currency = btn.dataset.currency;
        try {
          localStorage.setItem(STORAGE_KEYS.CURRENCY, state.currency);
        } catch {}
        renderAll();
      });
    });

    // Privacy mask toggle
    document.getElementById('privacyToggleBtn')?.addEventListener('click', () => {
      state.privacy = !state.privacy;
      try {
        localStorage.setItem(STORAGE_KEYS.PRIVACY, String(state.privacy));
      } catch {}
      renderAll();
    });

    // Live quotes fetch
    document.getElementById('liveQuoteBtn')?.addEventListener('click', fetchLiveQuotes);

    // Quick trade jump button
    document.getElementById('quickOpenTradeBtn')?.addEventListener('click', () => {
      switchTab('briefing');
      document.getElementById('admTradeTicker')?.focus();
    });

    // Equity curve range toggle
    document.querySelectorAll('#eqRangeGroup [data-eq-range]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('#eqRangeGroup .seg-btn').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        state.eqRangeDays = Number(btn.dataset.eqRange);
        renderEquityCurveAndMdd();
      });
    });

    // Holdings role filter
    document.querySelectorAll('#holdingRoleFilter [data-role]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.holdingRoleFilter = btn.dataset.role;
        renderHoldingsTab();
      });
    });

    // Copy Telegram Briefing & Download 7 Cards
    document.getElementById('copyBriefingMdBtn')?.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(state.data?.telegram_markdown || '');
        showToast('✈️ 텔레그램 브리핑 텍스트가 복사되었습니다.');
      } catch {
        showToast('클립보드 복사에 실패했습니다.', true);
      }
    });

    document.getElementById('downloadAllCardsBtn')?.addEventListener('click', () => {
      const keys = [
        'card_01_macro_overview',
        'card_02_cash_and_action',
        'card_03_micro_core_etfs',
        'card_04_micro_growth_stocks',
        'card_05_macro_market_news',
        'card_06_core_etf_and_spcx_news',
        'card_07_growth_stocks_news'
      ];
      keys.forEach((k, i) => {
        setTimeout(() => {
          const a = document.createElement('a');
          a.href = state.cardsMap?.[k] || `./cards/${k}.png`;
          a.download = `portfolio_${state.data.price_date}_0${i + 1}.png`;
          a.click();
        }, i * 180);
      });
      showToast('🖼️ 7장 세로 카드 이미지 다운로드를 시작합니다.');
    });

    // Lock Now button (Encrypted PWA mode)
    document.getElementById('lockNowBtn')?.addEventListener('click', () => {
      try {
        localStorage.removeItem(STORAGE_KEYS.PWA_PASS);
        sessionStorage.removeItem(STORAGE_KEYS.PWA_PASS);
      } catch {}
      state.data = null;
      state.cardsMap = null;
      document.getElementById('lockScreen').hidden = false;
      document.getElementById('unlockPassInput').value = '';
    });

    // Preferences & Alert Rules Dialog
    const prefsDlg = document.getElementById('prefsDialog');
    attachDialogLightDismiss(prefsDlg);

    const metaScheme = document.querySelector('meta[name="color-scheme"]');
    document.getElementById('themeToggleBtn')?.addEventListener('click', () => {
      const sysDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
      const sysScheme = sysDark ? 'dark' : 'light';
      const curMeta = metaScheme.content;
      const curRendered = curMeta === 'dark' || curMeta === 'light' ? curMeta : sysScheme;
      const target = curRendered === 'dark' ? 'light' : 'dark';

      if (target === sysScheme) {
        try {
          localStorage.removeItem('color-scheme');
        } catch {}
        metaScheme.content = 'light dark';
      } else {
        try {
          localStorage.setItem('color-scheme', target);
        } catch {}
        metaScheme.content = target;
      }
    });

    window.addEventListener('storage', (e) => {
      if (e.key === 'color-scheme' && metaScheme) {
        metaScheme.content = e.newValue ?? 'light dark';
      }
    });

    document.getElementById('openPrefsBtn')?.addEventListener('click', () => {
      populatePrefsDialog();
      prefsDlg.showModal();
    });
    document.getElementById('closePrefsBtn')?.addEventListener('click', () => prefsDlg.close());

    document.getElementById('prefsForm')?.addEventListener('submit', async () => {
      const colSel = document.getElementById('colorConventionSelect').value;
      state.colorMode = colSel;
      if (colSel === 'kr') document.documentElement.dataset.colorMode = 'kr';
      else delete document.documentElement.dataset.colorMode;
      try {
        localStorage.setItem(STORAGE_KEYS.COLOR_MODE, colSel);
      } catch {}

      const cfg = state.userAlertsConfig;
      if (cfg?.rules?.satellite_stock) {
        cfg.rules.satellite_stock.cost_loss_warning_pct = Number(document.getElementById('prefCostWarn').value);
        cfg.rules.satellite_stock.cost_loss_hard_stop_pct = Number(document.getElementById('prefCostStop').value);
      }
      if (cfg?.rules?.core_etf) {
        cfg.rules.core_etf.rsi_oversold_watch = Number(document.getElementById('prefRsiBuy').value);
      }
      for (const key of Object.keys(cfg?.enabled_alert_categories || {})) {
        const chk = document.querySelector(`input[name="pref_cat_${key}"]`);
        if (chk) cfg.enabled_alert_categories[key].enabled = chk.checked;
      }
      try {
        localStorage.setItem(STORAGE_KEYS.ALERTS_CFG, JSON.stringify(cfg));
      } catch {}

      if (state.isLocalAdmin) {
        await fetch('/api/update-alerts', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(cfg)
        }).catch(() => {});
      }
      renderAll();
      showToast('⚙️ 화면 및 알림 기준이 적용되었습니다.');
    });

    document.getElementById('resetPrefsBtn')?.addEventListener('click', () => {
      state.userAlertsConfig = JSON.parse(JSON.stringify(state.data.alerts_config || {}));
      try {
        localStorage.removeItem(STORAGE_KEYS.ALERTS_CFG);
      } catch {}
      populatePrefsDialog();
      renderAll();
      showToast('기본 설정으로 복원되었습니다.');
    });
  }

  function populatePrefsDialog() {
    document.getElementById('colorConventionSelect').value = state.colorMode;
    const cfg = state.userAlertsConfig || {};
    const sat = cfg.rules?.satellite_stock || {};
    const core = cfg.rules?.core_etf || {};
    document.getElementById('prefCostWarn').value = sat.cost_loss_warning_pct ?? -12;
    document.getElementById('prefCostStop').value = sat.cost_loss_hard_stop_pct ?? -15;
    document.getElementById('prefRsiBuy').value = core.rsi_oversold_watch ?? 40;

    const wrap = document.getElementById('prefAlertCategories');
    wrap.innerHTML = Object.entries(cfg.enabled_alert_categories || {})
      .map(
        ([k, v]) => `
        <label style="display:flex;align-items:flex-start;gap:0.55rem;padding:0.5rem 0.65rem;border-radius:0.6rem;background:var(--bg-subtle);cursor:pointer;">
          <input type="checkbox" name="pref_cat_${esc(k)}" ${v.enabled ? 'checked' : ''} style="margin-block-start:0.15rem;">
          <div>
            <div style="font-size:0.82rem;font-weight:700;">${esc(v.label)}</div>
            <div style="font-size:0.73rem;color:var(--text-secondary);">${esc(v.description)}</div>
          </div>
        </label>
      `
      )
      .join('');
  }

  function hydrateWithSignals(signalsObj, cardsMap = null) {
    state.data = signalsObj;
    state.cardsMap = cardsMap;
    state.userAlertsConfig = JSON.parse(JSON.stringify(signalsObj.alerts_config || {}));
    try {
      const savedCfg = localStorage.getItem(STORAGE_KEYS.ALERTS_CFG);
      if (savedCfg) state.userAlertsConfig = JSON.parse(savedCfg);
    } catch {}
    switchTab(state.activeTab);
    renderAll();
  }

  // ==================== BOOTSTRAP ====================

  async function boot() {
    initGlobalEvents();
    state.isLocalAdmin = await checkLocalServer();

    if (state.isLocalAdmin) {
      try {
        const res = await fetch('/api/state');
        if (res.ok) {
          const json = await res.json();
          if (json?.signals) {
            hydrateWithSignals(json.signals);
            return;
          }
        }
      } catch {}
    }

    if (window.STOCK_DECISION_DATA) {
      hydrateWithSignals(window.STOCK_DECISION_DATA);
      return;
    }

    // Encrypted PWA mode: fetch encrypted_bundle.json
    state.isEncryptedMode = true;
    const lockScreen = document.getElementById('lockScreen');
    const errBox = document.getElementById('unlockErrorMsg');

    let encryptedBundle = null;
    try {
      const res = await fetch(`./encrypted_bundle.json?t=${Date.now()}`);
      if (!res.ok) throw new Error('암호화된 데이터 번들을 찾을 수 없습니다.');
      encryptedBundle = await res.json();
    } catch (err) {
      lockScreen.hidden = false;
      errBox.hidden = false;
      errBox.textContent = err.message || '데이터 로드 오류';
      return;
    }

    const savedPass =
      localStorage.getItem(STORAGE_KEYS.PWA_PASS) ||
      sessionStorage.getItem(STORAGE_KEYS.PWA_PASS);

    if (savedPass) {
      try {
        const unlocked = await decryptBundle(encryptedBundle, savedPass);
        hydrateWithSignals(unlocked.signals, unlocked.cards_map || null);
        return;
      } catch {
        localStorage.removeItem(STORAGE_KEYS.PWA_PASS);
        sessionStorage.removeItem(STORAGE_KEYS.PWA_PASS);
      }
    }

    lockScreen.hidden = false;
    document.getElementById('unlockForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pass = document.getElementById('unlockPassInput').value;
      const remember = document.getElementById('rememberDeviceChk').checked;
      const btn = document.getElementById('unlockSubmitBtn');
      errBox.hidden = true;
      btn.disabled = true;
      btn.textContent = '⏳ 복호화 중...';
      try {
        const unlocked = await decryptBundle(encryptedBundle, pass);
        try {
          if (remember) localStorage.setItem(STORAGE_KEYS.PWA_PASS, pass);
          else sessionStorage.setItem(STORAGE_KEYS.PWA_PASS, pass);
        } catch {}
        lockScreen.hidden = true;
        hydrateWithSignals(unlocked.signals, unlocked.cards_map || null);
        showToast('🔓 포트폴리오 잠금이 해제되었습니다.');
      } catch {
        errBox.hidden = false;
        errBox.textContent = '비밀번호가 일치하지 않습니다. 다시 확인해 주세요.';
      } finally {
        btn.disabled = false;
        btn.textContent = '🔓 복호화 및 대시보드 열기';
      }
    });
  }

  boot();
})();
