// frontend/js/api.js – Shared API Client
// Kết nối PHP backend – Hệ thống Hybrid Blockchain BlockCert

const API_BASE = (() => {
  const s = window.location.pathname;
  // Tự phát hiện đường dẫn backend từ vị trí frontend
  if (s.includes('/blockcert-php/') || s.includes('/blockcert/')) {
    const base = s.substring(0, s.indexOf('/', 1));
    return base + '/backend/index.php';
  }
  return '../backend/index.php';
})();

// ─── Auth ─────────────────────────────────────────────────
const Auth = {
  getToken: ()     => sessionStorage.getItem('bc_token'),
  getUser:  ()     => JSON.parse(sessionStorage.getItem('bc_user') || 'null'),
  set(token, user) { sessionStorage.setItem('bc_token', token); sessionStorage.setItem('bc_user', JSON.stringify(user)); },
  clear()          { sessionStorage.removeItem('bc_token'); sessionStorage.removeItem('bc_user'); },
  isLoggedIn:  ()  => !!sessionStorage.getItem('bc_token'),
};

// ─── HTTP ─────────────────────────────────────────────────
async function http(method, path, body) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  const token = Auth.getToken();
  if (token) opts.headers['Authorization'] = 'Bearer ' + token;
  if (body)  opts.body = JSON.stringify(body);
  const res  = await fetch(API_BASE + path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// ─── API Methods ──────────────────────────────────────────
const API = {
  login:          (u, p)            => http('POST', '/auth/login',           { username: u, password: p }),
  changePassword: (oldP, newP)      => http('POST', '/auth/change-password', { oldPassword: oldP, newPassword: newP }),
  listCerts:      (q='', status='') => http('GET',  `/certs?q=${encodeURIComponent(q)}&status=${status}`),
  getCert:        id                => http('GET',  `/certs/${id}`),
  createCert:     data              => http('POST', '/certs', data),
  updateCert:     (id, data)        => http('PUT',  `/certs/${id}`, data),
  revokeCert:     (id, reason)      => http('PATCH',`/certs/${id}/revoke`,  { reason }),
  restoreCert:    id                => http('PATCH',`/certs/${id}/restore`),
  getHistory:     id                => http('GET',  `/certs/${id}/history`),
  getStats:       ()                => http('GET',  '/certs/admin/stats'),
  verifyCert:     id                => http('GET',  `/certs/verify/${encodeURIComponent(id)}`),
};

// ─── Toast ────────────────────────────────────────────────
function toast(msg, type = 'ok') {
  let el = document.getElementById('bc-toast');
  if (!el) {
    el = document.createElement('div');
    el.id = 'bc-toast';
    el.style.cssText = 'position:fixed;bottom:28px;right:28px;z-index:9999;display:flex;flex-direction:column;gap:8px;pointer-events:none';
    document.body.appendChild(el);
  }
  const colors = {
    ok:   ['#34d399','rgba(16,185,129,0.12)','rgba(16,185,129,0.35)'],
    err:  ['#f87171','rgba(239,68,68,0.12)','rgba(239,68,68,0.35)'],
    info: ['#93c5fd','rgba(37,99,235,0.12)','rgba(37,99,235,0.35)'],
    warn: ['#fbbf24','rgba(245,158,11,0.12)','rgba(245,158,11,0.35)'],
  };
  const [col, bg, border] = colors[type] || colors.info;
  const div = document.createElement('div');
  div.style.cssText = `padding:12px 18px;border-radius:10px;font-size:.85rem;font-weight:600;color:${col};background:${bg};border:1px solid ${border};font-family:'Space Grotesk',sans-serif;min-width:260px;max-width:380px;box-shadow:0 8px 24px rgba(0,0,0,0.4);animation:bcTi .3s ease;pointer-events:auto`;
  if (!document.getElementById('bc-toast-style')) {
    const s = document.createElement('style');
    s.id = 'bc-toast-style';
    s.textContent = '@keyframes bcTi{from{opacity:0;transform:translateX(20px)}to{opacity:1;transform:translateX(0)}}';
    document.head.appendChild(s);
  }
  div.textContent = msg;
  el.appendChild(div);
  setTimeout(() => div.remove(), 3500);
}

// ─── Loading overlay ──────────────────────────────────────
function showLoading(msg = 'Đang xử lý...') {
  let el = document.getElementById('bc-loading');
  if (!el) {
    el = document.createElement('div');
    el.id = 'bc-loading';
    el.style.cssText = 'position:fixed;inset:0;background:rgba(3,7,18,0.78);z-index:8888;display:flex;flex-direction:column;align-items:center;justify-content:center;backdrop-filter:blur(4px)';
    el.innerHTML = `<div style="width:44px;height:44px;border:3px solid rgba(37,99,235,0.2);border-top-color:#2563eb;border-radius:50%;animation:bcSpin .8s linear infinite;margin-bottom:16px"></div><p id="bc-loading-msg" style="color:#93c5fd;font-family:'Space Grotesk',sans-serif;font-size:.9rem;text-align:center;max-width:300px">${msg}</p><style>@keyframes bcSpin{to{transform:rotate(360deg)}}</style>`;
    document.body.appendChild(el);
  } else {
    document.getElementById('bc-loading-msg').textContent = msg;
    el.style.display = 'flex';
  }
}
function hideLoading() { const el = document.getElementById('bc-loading'); if (el) el.style.display = 'none'; }

// ─── Helpers ──────────────────────────────────────────────
const fmtDate = d => {
  if (!d) return '–';
  const s = typeof d === 'string' ? d.substring(0, 10) : String(d);
  const [y, m, day] = s.split('-');
  return `${day}/${m}/${y}`;
};
const fmtDateTime  = d => d ? new Date(d).toLocaleString('vi-VN') : '–';
const xepLoaiColor = xl => ({ 'Xuất Sắc':'#fbbf24','Giỏi':'#93c5fd','Khá':'#86efac' }[xl] || '#94a3b8');
const actionLabel  = a  => ({ CREATE:'✅ Cấp mới', UPDATE:'✏️ Cập nhật', REVOKE:'🚫 Thu hồi', RESTORE:'♻️ Khôi phục' }[a] || a);
const shortHash    = h  => h && h.length > 20 ? h.slice(0, 10) + '…' + h.slice(-8) : (h || '–');
const sepoliaExplorer = tx => tx && tx !== 'pending' ? `https://sepolia.etherscan.io/tx/${tx}` : '#';
