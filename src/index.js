// ==========================================
// KONFIGURASI
// ==========================================
function getConfig(env) {
  return {
    ADMIN_SECRET: env?.ADMIN_SECRET || "Ipulapik999#",
    ENCRYPTION_KEY: env?.ENCRYPTION_KEY || "KanaArimaKawai67"
  };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const config = getConfig(env);

    const addCorsHeaders = (res) => {
      const headers = new Headers(res.headers);
      headers.set('Access-Control-Allow-Origin', '*');
      headers.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS, HEAD');
      headers.set('Access-Control-Allow-Headers', '*');
      headers.set('Access-Control-Expose-Headers', '*');
      headers.set('Cross-Origin-Resource-Policy', 'cross-origin');
      headers.set('Timing-Allow-Origin', '*');
      headers.delete('x-frame-options');
      headers.delete('content-security-policy');
      return new Response(res.body, {
        status: res.status,
        statusText: res.statusText,
        headers
      });
    };

    if (request.method === 'OPTIONS') {
      return addCorsHeaders(new Response(null, { status: 204 }));
    }

    // ---------------------------------------------------------
    // 1. SYSTEM AUTHENTICATION & ADMIN ROUTING
    // ---------------------------------------------------------
    const authHash = await getAuthHash(config.ADMIN_SECRET);

    // Proses LOGIN
    if (path === '/_admin/login' && request.method === 'POST') {
      const formData = await request.formData();
      const password = formData.get('password');

      if (password === config.ADMIN_SECRET) {
        return new Response(null, {
          status: 302,
          headers: {
            'Location': '/_admin',
            'Set-Cookie': `admin_session=${authHash}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`
          }
        });
      } else {
        return new Response(renderLoginPage('Password Salah, Coba Lagi!'), {
          headers: { 'Content-Type': 'text/html; charset=utf-8' }
        });
      }
    }

    // Proses LOGOUT
    if (path === '/_admin/logout') {
      return new Response(null, {
        status: 302,
        headers: {
          'Location': '/_admin',
          'Set-Cookie': `admin_session=; Path=/; Max-Age=0`
        }
      });
    }

    // Cek Status Auth Cookie
    const isAuthed = isAuthenticated(request, authHash);

    // Halaman Utama Admin (Dashboard / Login)
    if (path === '/_admin' || path === '/_admin/') {
      if (!isAuthed) {
        return new Response(renderLoginPage(), {
          headers: { 'Content-Type': 'text/html; charset=utf-8' }
        });
      }

      // Ambil daftar gambar yang tersimpan dari D1
      const msg = url.searchParams.get('msg') || '';
      const { results } = await env.DB.prepare("SELECT slug, encrypted_url, folder_name, created_at FROM images ORDER BY created_at DESC LIMIT 500").all();

      return new Response(renderDashboardPage(results || [], msg, url.origin), {
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      });
    }

    // API: Tambah Link Baru - Manual atau Mass Upload (Harus Login)
    if (path === '/_admin/add' && request.method === 'POST') {
      if (!isAuthed) return new Response('Unauthorized', { status: 401 });

      const formData = await request.formData();
      const mode = formData.get('mode') || 'manual';

      if (mode === 'mass') {
        const folderName = (formData.get('folder_name') || '').trim().replace(/^\/+|\/+$/g, '');
        const urlsText = (formData.get('urls') || '').trim();

        if (!folderName || !urlsText) {
          return new Response(null, { status: 302, headers: { 'Location': '/_admin?msg=error_empty' } });
        }

        const urlList = urlsText.split(/\r?\n/).map(u => u.trim()).filter(u => u.length > 0);

        if (urlList.length === 0) {
          return new Response(null, { status: 302, headers: { 'Location': '/_admin?msg=error_empty' } });
        }

        // Loop dan simpan semua link mass upload dengan penomoran otomatis
        for (let i = 0; i < urlList.length; i++) {
          const itemUrl = urlList[i];
          const seq = i + 1;
          const slug = `${folderName}/${seq}`;
          const encryptedUrl = await encrypt(itemUrl, config.ENCRYPTION_KEY);

          await env.DB.prepare("INSERT OR REPLACE INTO images (slug, encrypted_url, folder_name) VALUES (?, ?, ?)").bind(slug, encryptedUrl, folderName).run();
        }

        return new Response(null, { status: 302, headers: { 'Location': '/_admin?msg=success_added_mass' } });
      } else {
        // Mode Manual
        const slug = (formData.get('slug') || '').trim().replace(/^\/+/, '');
        const imageUrl = (formData.get('url') || '').trim();

        if (!slug || !imageUrl) {
          return new Response(null, { status: 302, headers: { 'Location': '/_admin?msg=error_empty' } });
        }

        // Enkripsi URL
        const encryptedUrl = await encrypt(imageUrl, config.ENCRYPTION_KEY);
        await env.DB.prepare("INSERT OR REPLACE INTO images (slug, encrypted_url, folder_name) VALUES (?, ?, NULL)").bind(slug, encryptedUrl).run();

        return new Response(null, { status: 302, headers: { 'Location': '/_admin?msg=success_added' } });
      }
    }

    // API: Hapus Single Link (Harus Login)
    if (path === '/_admin/delete' && request.method === 'POST') {
      if (!isAuthed) return new Response('Unauthorized', { status: 401 });

      const formData = await request.formData();
      const slug = formData.get('slug');

      if (slug) {
        await env.DB.prepare("DELETE FROM images WHERE slug = ?").bind(slug).run();
      }

      return new Response(null, { status: 302, headers: { 'Location': '/_admin?msg=success_deleted' } });
    }

    // API: Hapus Seluruh Folder (Harus Login)
    if (path === '/_admin/delete-folder' && request.method === 'POST') {
      if (!isAuthed) return new Response('Unauthorized', { status: 401 });

      const formData = await request.formData();
      const folderName = formData.get('folder_name');

      if (folderName) {
        await env.DB.prepare("DELETE FROM images WHERE folder_name = ?").bind(folderName).run();
      }

      return new Response(null, { status: 302, headers: { 'Location': '/_admin?msg=success_folder_deleted' } });
    }

    // Hindari request yang tidak perlu
    if (path === '/favicon.ico' || path === '/') {
      return new Response('Proxy Gambar Aktif', { status: 200 });
    }

    // ---------------------------------------------------------
    // 2. PUBLIC PROXY & CACHE ENGINE
    // ---------------------------------------------------------
    const cache = caches.default;
    const cacheKey = new Request(url.toString(), request);

    // a. Cek Cache CDN Cloudflare
    let response = await cache.match(cacheKey);
    if (response) {
      return addCorsHeaders(response); // Return dari CDN Cache dengan CORS & CORP Headers!
    }

    // b. Query ke D1 kalau Cache Kosong
    const slug = decodeURIComponent(path.substring(1));
    const record = await env.DB.prepare("SELECT encrypted_url FROM images WHERE slug = ?").bind(slug).first();

    if (!record) return addCorsHeaders(new Response('Gambar tidak ditemukan', { status: 404 }));

    // c. Dekripsi URL & Fetch Gambar Asli
    let originalUrl;
    try {
      originalUrl = await decrypt(record.encrypted_url, config.ENCRYPTION_KEY);
    } catch (e) {
      return addCorsHeaders(new Response('Gagal mendekripsi URL', { status: 500 }));
    }

    const imageRequest = new Request(originalUrl, {
      headers: { ...request.headers, 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' }
    });

    let imageResponse = await fetch(imageRequest);
    if (!imageResponse.ok) return addCorsHeaders(new Response('Gagal mengambil gambar dari server asal', { status: 502 }));

    // d. Buat Response Baru & Inject Cache-Control (1 Tahun) & CORS/CORP Headers
    response = new Response(imageResponse.body, imageResponse);
    response.headers.set('Cache-Control', 'public, max-age=31536000, s-maxage=31536000, immutable');
    response.headers.delete('set-cookie');

    response = addCorsHeaders(response);

    // e. Simpan ke Cache Cloudflare
    ctx.waitUntil(cache.put(cacheKey, response.clone()));

    return response;
  }
};

// ==========================================
// HELPER AUTH & SECURITY
// ==========================================
async function getAuthHash(secret) {
  const msgBuffer = new TextEncoder().encode(secret + "_salt_secret_key");
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function isAuthenticated(request, validHash) {
  const cookie = request.headers.get('Cookie') || '';
  return cookie.includes(`admin_session=${validHash}`);
}

// ==========================================
// ENKRIPSI WEB CRYPTO API (AES-GCM)
// ==========================================
const enc = new TextEncoder();
const dec = new TextDecoder();

async function getCryptoKey(secret) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(secret.padEnd(32, '0').slice(0, 32)), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: enc.encode("garam-proxy-123"), iterations: 100000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false, ["encrypt", "decrypt"]
  );
}

async function encrypt(text, secret) {
  const key = await getCryptoKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(text));
  const combined = new Uint8Array(iv.length + encrypted.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(encrypted), iv.length);
  return btoa(String.fromCharCode(...combined));
}

async function decrypt(base64, secret) {
  const key = await getCryptoKey(secret);
  const combined = new Uint8Array(atob(base64).split('').map(c => c.charCodeAt(0)));
  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return dec.decode(decrypted);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ==========================================
// HTML TEMPLATES (MOBILE FRIENDLY UI)
// ==========================================
function renderLoginPage(error = '') {
  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Login Admin Proxy</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; }
    .card { background: #1e293b; border-radius: 16px; padding: 24px; width: 100%; max-width: 360px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); border: 1px solid #334155; }
    h2 { margin-bottom: 20px; font-size: 20px; text-align: center; color: #38bdf8; }
    input { width: 100%; padding: 14px; border-radius: 10px; border: 1px solid #475569; background: #0f172a; color: #fff; font-size: 16px; margin-bottom: 16px; outline: none; }
    input:focus { border-color: #38bdf8; }
    button { width: 100%; padding: 14px; border-radius: 10px; border: none; background: #0284c7; color: white; font-weight: bold; font-size: 16px; cursor: pointer; }
    button:active { background: #0369a1; }
    .error { background: #7f1d1d; color: #fca5a5; padding: 10px; border-radius: 8px; font-size: 14px; margin-bottom: 16px; text-align: center; }
  </style>
</head>
<body>
  <div class="card">
    <h2>🔒 Admin Proxy Login</h2>
    ${error ? `<div class="error">${escapeHtml(error)}</div>` : ''}
    <form action="/_admin/login" method="POST">
      <input type="password" name="password" placeholder="Masukkan Password Admin" required autofocus>
      <button type="submit">Masuk Dashboard</button>
    </form>
  </div>
</body>
</html>`;
}

function renderDashboardPage(images, msg, origin) {
  let alertHtml = '';
  if (msg === 'success_added') alertHtml = '<div class="alert success">✅ Link Proxy Single Berhasil Dibuat!</div>';
  if (msg === 'success_added_mass') alertHtml = '<div class="alert success">🚀 Mass Upload Berhasil! Semua Link Tersimpan Dalam Folder.</div>';
  if (msg === 'success_deleted') alertHtml = '<div class="alert success">🗑️ Link Berhasil Dihapus!</div>';
  if (msg === 'success_folder_deleted') alertHtml = '<div class="alert success">🗑️ Seluruh Folder Berhasil Dihapus!</div>';
  if (msg === 'error_empty') alertHtml = '<div class="alert error">⚠️ Data Wajib Diisi dengan Lengkap!</div>';

  // Helper for natural numerical sorting (e.g. folder/1, folder/2 ... folder/10)
  const getSortKey = (slug) => {
    const parts = slug.split('/');
    const lastPart = parts[parts.length - 1];
    const num = parseInt(lastPart, 10);
    return isNaN(num) ? slug : num;
  };

  const sortItems = (items) => {
    return items.sort((a, b) => {
      const keyA = getSortKey(a.slug);
      const keyB = getSortKey(b.slug);
      if (typeof keyA === 'number' && typeof keyB === 'number') {
        return keyA - keyB;
      }
      return String(a.slug).localeCompare(String(b.slug));
    });
  };

  // Grouping images by folder_name
  const folderMap = {};
  const ungroupedList = [];

  images.forEach(img => {
    if (img.folder_name) {
      if (!folderMap[img.folder_name]) {
        folderMap[img.folder_name] = [];
      }
      folderMap[img.folder_name].push(img);
    } else {
      ungroupedList.push(img);
    }
  });

  const folderNames = Object.keys(folderMap);

  let foldersHtml = '';
  let singlesHtml = '';

  if (images.length === 0) {
    foldersHtml = '<p style="text-align:center; color:#94a3b8; padding:20px;">Belum ada link tersimpan.</p>';
    singlesHtml = '<p style="text-align:center; color:#94a3b8; padding:20px;">Belum ada link satuan tersimpan.</p>';
  } else {
    // Render Folder Groups
    if (folderNames.length === 0) {
      foldersHtml = '<p style="text-align:center; color:#94a3b8; padding:20px;">Belum ada folder tersimpan.</p>';
    } else {
      folderNames.forEach((folder, idx) => {
        const items = sortItems(folderMap[folder]);
        const folderUrls = items.map(i => `${origin}/${i.slug}`).join('\n');
        const folderId = `folder_${idx}`;

        const itemsMarkup = items.map(img => `
          <div class="item">
            <div class="item-info">
              <div class="item-slug">/${escapeHtml(img.slug)}</div>
              <div class="item-url">${escapeHtml(origin)}/${escapeHtml(img.slug)}</div>
            </div>
            <div class="item-actions">
              <button type="button" class="btn-copy" data-url="${escapeHtml(origin)}/${escapeHtml(img.slug)}">Salin</button>
              <form action="/_admin/delete" method="POST" style="margin:0;" onsubmit="return confirm('Hapus link ini?')">
                <input type="hidden" name="slug" value="${escapeHtml(img.slug)}">
                <button type="submit" class="btn-delete">Hapus</button>
              </form>
            </div>
          </div>
        `).join('');

        foldersHtml += `
          <div class="folder-card">
            <div class="folder-header" onclick="toggleFolder('${folderId}')">
              <div class="folder-title">
                📁 <span>${escapeHtml(folder)}</span>
                <span class="badge">${items.length} gambar</span>
              </div>
              <div class="folder-toggle-icon" id="icon-${folderId}">▼</div>
            </div>
            <div class="folder-actions">
              <button type="button" class="btn-copy-all" data-urls="${escapeHtml(folderUrls)}">📋 Salin Semua Link Folder</button>
              <form action="/_admin/delete-folder" method="POST" style="margin:0;" onsubmit="return confirm('Hapus seluruh folder?')">
                <input type="hidden" name="folder_name" value="${escapeHtml(folder)}">
                <button type="submit" class="btn-delete-folder">🗑️ Hapus Folder</button>
              </form>
            </div>
            <div class="folder-content" id="folder-content-${folderId}">
              ${itemsMarkup}
            </div>
          </div>
        `;
      });
    }

    // Render Ungrouped / Single items
    if (ungroupedList.length === 0) {
      singlesHtml = '<p style="text-align:center; color:#94a3b8; padding:20px;">Belum ada link satuan tersimpan.</p>';
    } else {
      const sortedUngrouped = sortItems(ungroupedList);
      const itemsMarkup = sortedUngrouped.map(img => `
        <div class="item">
          <div class="item-info">
            <div class="item-slug">/${escapeHtml(img.slug)}</div>
            <div class="item-url">${escapeHtml(origin)}/${escapeHtml(img.slug)}</div>
          </div>
          <div class="item-actions">
            <button type="button" class="btn-copy" data-url="${escapeHtml(origin)}/${escapeHtml(img.slug)}">Salin</button>
            <form action="/_admin/delete" method="POST" style="margin:0;" onsubmit="return confirm('Hapus link ini?')">
              <input type="hidden" name="slug" value="${escapeHtml(img.slug)}">
              <button type="submit" class="btn-delete">Hapus</button>
            </form>
          </div>
        </div>
      `).join('');

      singlesHtml += `
        <div class="folder-card">
          <div class="folder-header">
            <div class="folder-title">
              📄 <span>Daftar Link Satuan</span>
              <span class="badge">${ungroupedList.length} gambar</span>
            </div>
          </div>
          <div class="folder-content" style="display: block; padding-top: 10px;">
            ${itemsMarkup}
          </div>
        </div>
      `;
    }
  }

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Dashboard Admin Proxy</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: #0f172a; color: #f8fafc; padding: 16px; max-width: 650px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; padding-bottom: 12px; border-bottom: 1px solid #334155; }
    h1 { font-size: 18px; color: #38bdf8; }
    .btn-logout { background: #334155; color: #f1f5f9; text-decoration: none; padding: 8px 14px; border-radius: 8px; font-size: 13px; font-weight: 500; }

    .card { background: #1e293b; border-radius: 12px; padding: 16px; margin-bottom: 20px; border: 1px solid #334155; }
    .card h2 { font-size: 15px; margin-bottom: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; }

    .tab-container { display: flex; gap: 8px; margin-bottom: 16px; background: #0f172a; padding: 4px; border-radius: 10px; border: 1px solid #334155; }
    .tab-btn { flex: 1; padding: 10px; border: none; background: transparent; color: #94a3b8; font-size: 14px; font-weight: bold; border-radius: 8px; cursor: pointer; transition: all 0.2s; }
    .tab-btn.active { background: #0284c7; color: #ffffff; }

    label { display: block; font-size: 12px; color: #cbd5e1; margin-bottom: 4px; }
    input[type="text"], input[type="url"], textarea { width: 100%; padding: 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #fff; font-size: 14px; margin-bottom: 12px; outline: none; }
    textarea { resize: vertical; font-family: monospace; }
    input:focus, textarea:focus { border-color: #38bdf8; }

    button.btn-primary { width: 100%; padding: 12px; border-radius: 8px; border: none; background: #0284c7; color: white; font-size: 15px; font-weight: bold; cursor: pointer; }
    button.btn-primary:active { background: #0369a1; }

    .alert { padding: 12px; border-radius: 8px; font-size: 14px; margin-bottom: 16px; text-align: center; }
    .alert.success { background: #065f46; color: #a7f3d0; }
    .alert.error { background: #7f1d1d; color: #fca5a5; }

    .folder-card { background: #1e293b; border-radius: 12px; padding: 14px; margin-bottom: 16px; border: 1px solid #334155; }
    .folder-header { display: flex; justify-content: space-between; align-items: center; cursor: pointer; user-select: none; }
    .folder-title { font-size: 16px; font-weight: bold; color: #38bdf8; display: flex; align-items: center; gap: 8px; word-break: break-all; }
    .badge { background: #334155; color: #cbd5e1; font-size: 11px; padding: 2px 8px; border-radius: 12px; font-weight: normal; white-space: nowrap; }
    .folder-toggle-icon { font-size: 12px; color: #94a3b8; transition: transform 0.2s; }

    .folder-actions { display: flex; gap: 8px; margin-top: 10px; margin-bottom: 10px; padding-bottom: 10px; border-bottom: 1px dashed #334155; }
    .btn-copy-all { flex: 1; padding: 8px; border-radius: 6px; border: none; background: #0369a1; color: white; font-weight: bold; cursor: pointer; font-size: 12px; }
    .btn-delete-folder { padding: 8px 12px; border-radius: 6px; border: none; background: #991b1b; color: white; font-weight: bold; cursor: pointer; font-size: 12px; }

    .folder-content { display: block; margin-top: 8px; }

    .item { background: #0f172a; border-radius: 10px; padding: 10px; margin-bottom: 8px; border: 1px solid #334155; display: flex; flex-direction: column; gap: 6px; }
    .item-slug { font-weight: bold; color: #38bdf8; font-size: 14px; word-break: break-all; }
    .item-url { font-size: 12px; color: #64748b; word-break: break-all; }
    .item-actions { display: flex; gap: 8px; margin-top: 2px; }
    .btn-copy { flex: 1; padding: 6px; border-radius: 6px; border: none; background: #334155; color: #38bdf8; font-weight: bold; cursor: pointer; font-size: 12px; }
    .btn-delete { padding: 6px 10px; border-radius: 6px; border: none; background: #7f1d1d; color: #fca5a5; font-weight: bold; cursor: pointer; font-size: 12px; }
  </style>
</head>
<body>
  <header>
    <h1>🚀 Image Proxy Manager</h1>
    <a href="/_admin/logout" class="btn-logout">Logout</a>
  </header>

  ${alertHtml}

  <div class="card">
    <h2>Tambah Proxy Baru</h2>

    <div class="tab-container">
      <button type="button" id="tab-manual" class="tab-btn active" onclick="switchMode('manual')">Upload Manual</button>
      <button type="button" id="tab-mass" class="tab-btn" onclick="switchMode('mass')">Mass Upload</button>
    </div>

    <form action="/_admin/add" method="POST">
      <input type="hidden" name="mode" id="upload-mode" value="manual">

      <!-- Section Upload Manual -->
      <div id="section-manual">
        <label>Custom Name / Slug URL</label>
        <input type="text" name="slug" id="input-slug" placeholder="Contoh: Gambar_Poster_Film" autocomplete="off">

        <label>URL Gambar Asli</label>
        <input type="url" name="url" id="input-url" placeholder="Contoh: https://domain-lain.com/foto.jpg" autocomplete="off">
      </div>

      <!-- Section Mass Upload -->
      <div id="section-mass" style="display: none;">
        <label>Nama Base / Folder Sesi Massal</label>
        <input type="text" name="folder_name" id="input-folder" placeholder="Contoh: Naruto_Episode_1" autocomplete="off">

        <label>Daftar URL Gambar (Satu URL per baris)</label>
        <textarea name="urls" id="input-urls" rows="6" placeholder="https://domain.com/gambar1.jpg&#10;https://domain.com/gambar2.jpg&#10;https://domain.com/gambar3.jpg"></textarea>
      </div>

      <button type="submit" class="btn-primary">+ Buat Link Proxy</button>
    </form>
  </div>

  <div class="card">
    <h2>Daftar Link (${images.length} Total)</h2>

    <div class="tab-container">
      <button type="button" id="tab-list-folder" class="tab-btn active" onclick="switchListTab('folder')">📁 Link Folder (${folderNames.length})</button>
      <button type="button" id="tab-list-single" class="tab-btn" onclick="switchListTab('single')">📄 Link Satuan (${ungroupedList.length})</button>
    </div>

    <div id="section-list-folder">
      ${foldersHtml}
    </div>

    <div id="section-list-single" style="display: none;">
      ${singlesHtml}
    </div>
  </div>

  <script>
    function switchListTab(tab) {
      const tabFolder = document.getElementById('tab-list-folder');
      const tabSingle = document.getElementById('tab-list-single');
      const secFolder = document.getElementById('section-list-folder');
      const secSingle = document.getElementById('section-list-single');

      if (tab === 'folder') {
        tabFolder.classList.add('active');
        tabSingle.classList.remove('active');
        secFolder.style.display = 'block';
        secSingle.style.display = 'none';
      } else {
        tabFolder.classList.remove('active');
        tabSingle.classList.add('active');
        secFolder.style.display = 'none';
        secSingle.style.display = 'block';
      }
    }

    function switchMode(mode) {
      document.getElementById('upload-mode').value = mode;
      const tabManual = document.getElementById('tab-manual');
      const tabMass = document.getElementById('tab-mass');
      const secManual = document.getElementById('section-manual');
      const secMass = document.getElementById('section-mass');

      const inputSlug = document.getElementById('input-slug');
      const inputUrl = document.getElementById('input-url');
      const inputFolder = document.getElementById('input-folder');
      const inputUrls = document.getElementById('input-urls');

      if (mode === 'manual') {
        tabManual.classList.add('active');
        tabMass.classList.remove('active');
        secManual.style.display = 'block';
        secMass.style.display = 'none';

        inputSlug.required = true;
        inputUrl.required = true;
        inputFolder.required = false;
        inputUrls.required = false;
      } else {
        tabManual.classList.remove('active');
        tabMass.classList.add('active');
        secManual.style.display = 'none';
        secMass.style.display = 'block';

        inputSlug.required = false;
        inputUrl.required = false;
        inputFolder.required = true;
        inputUrls.required = true;
      }
    }

    // Default init manual
    switchMode('manual');

    function toggleFolder(folderId) {
      const content = document.getElementById('folder-content-' + folderId);
      const icon = document.getElementById('icon-' + folderId);
      if (content) {
        if (content.style.display === 'none') {
          content.style.display = 'block';
          if (icon) icon.innerText = '▼';
        } else {
          content.style.display = 'none';
          if (icon) icon.innerText = '▶';
        }
      }
    }

    document.addEventListener('click', function(e) {
      if (e.target.classList.contains('btn-copy')) {
        const url = e.target.getAttribute('data-url');
        if (url) {
          navigator.clipboard.writeText(url).then(() => {
            alert('Link berhasil disalin!');
          }).catch(() => {
            prompt('Salin link manual:', url);
          });
        }
      }
      if (e.target.classList.contains('btn-copy-all')) {
        const urls = e.target.getAttribute('data-urls');
        if (urls) {
          navigator.clipboard.writeText(urls).then(() => {
            alert('Semua link folder berhasil disalin!');
          }).catch(() => {
            prompt('Salin semua link:', urls);
          });
        }
      }
    });
  </script>
</body>
</html>`;
}
