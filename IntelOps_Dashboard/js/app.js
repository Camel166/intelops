
/* IntelOps - GitHub Connected IOC Dashboard */
'use strict';

const API = '/api/iocs';
const ADMIN_KEY_STORAGE = 'intelops_admin_key_v1';

const TYPES = [
  'IPv4', 'IPv6', 'Domain', 'URL',
  'MD5', 'SHA1', 'SHA256'
];

let allIOCs = [];
let visibleIOCs = [];
let datasetCounts = {};
let loading = false;

const datasetFiles = [
  { key: 'domains', file: 'domains.csv', purpose: 'Domain and URL indicators' },
  { key: 'ips', file: 'ips.csv', purpose: 'IPv4 and IPv6 indicators' },
  { key: 'hashes', file: 'hashes.csv', purpose: 'MD5, SHA1 and SHA256 hashes' }
];

const $ = id => document.getElementById(id);

function escapeHTML(value) {
  return String(value ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  })[c]);
}

function getAdminKey() {
  return sessionStorage.getItem(ADMIN_KEY_STORAGE) || '';
}

function setAdminKey() {
  const key = prompt('Enter your IntelOps admin key:');
  if (key === null) return;

  if (!key.trim()) {
    alert('Admin key cannot be empty.');
    return;
  }

  sessionStorage.setItem(ADMIN_KEY_STORAGE, key.trim());
  alert('Admin key saved for this browser session.');
}

function keyOf(item) {
  return `${item.type}|${String(item.value).trim().toLowerCase()}`;
}

function normalizeIOC(item) {
  const raw = String(item.type || '').toLowerCase();

  const types = {
    ipv4: 'IPv4',
    ipv6: 'IPv6',
    domain: 'Domain',
    url: 'URL',
    md5: 'MD5',
    sha1: 'SHA1',
    sha256: 'SHA256'
  };

  const type = types[raw];

  if (!type || !String(item.value || '').trim()) return null;

  return {
    type,
    value: String(item.value).trim(),
    source: item.source || 'GitHub CSV',
    custom: true,
    addedAt: item.addedAt || ''
  };
}

function setMessage(message, kind = '') {
  const el = $('formMessage');
  if (!el) return;

  el.textContent = message;
  el.className = `form-message ${kind}`;
}

async function apiRequest(method = 'GET', body = null) {
  const headers = {
    'Accept': 'application/json'
  };

  if (body) headers['Content-Type'] = 'application/json';

  if (method !== 'GET') {
    const key = getAdminKey();

    if (!key) {
      setAdminKey();
      if (!getAdminKey()) throw new Error('Admin key is required.');
    }

    headers['X-Admin-Key'] = getAdminKey();
  }

  const response = await fetch(API, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
    cache: 'no-store'
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    if (response.status === 401) {
      sessionStorage.removeItem(ADMIN_KEY_STORAGE);
    }

    throw new Error(result.error || `Request failed (${response.status})`);
  }

  return result;
}

function countType(type) {
  return allIOCs.filter(x => x.type === type).length;
}

function categoryCounts() {
  return [
    countType('IPv4') + countType('IPv6'),
    countType('Domain') + countType('URL'),
    countType('MD5') + countType('SHA1') + countType('SHA256')
  ];
}

function renderCharts() {
  const palette = [
    '#8b7cff', '#6d8dff', '#4da3ff',
    '#58c6d8', '#f6a45c', '#e98bba', '#48d6a0'
  ];

  const counts = TYPES.map(countType);
  const categories = categoryCounts();

  function donut(el, labels, values, colors) {
    if (!el) return;

    const sum = values.reduce((a, b) => a + b, 0);
    let cursor = 0;

    const segments = values.map((value, index) => {
      const start = cursor;
      cursor += sum ? 100 * value / sum : 0;
      return `${colors[index]} ${start}% ${cursor}%`;
    });

    el.innerHTML = `
      <div class="donut-ring"
        style="background:${sum
          ? `conic-gradient(${segments.join(',')})`
          : 'conic-gradient(#293650 0% 100%)'}">
        <div class="donut-center">
          <strong>${sum.toLocaleString()}</strong>
          <small>Unique IOCs</small>
        </div>
      </div>
      <div class="offline-legend">
        ${labels.map((label, i) => `
          <span>
            <i style="background:${colors[i]}"></i>
            ${escapeHTML(label)}
            <b>${values[i].toLocaleString()}</b>
          </span>
        `).join('')}
      </div>
    `;
  }

  donut($('typeChart'), TYPES, counts, palette);

  const bars = $('sourceChart');

  if (bars) {
    const max = Math.max(1, ...counts);

    bars.innerHTML = TYPES.map((label, i) => `
      <div class="bar-line">
        <span>${label}</span>
        <div class="bar-track">
          <i style="width:${counts[i] / max * 100}%;background:${palette[i]}"></i>
        </div>
        <b>${counts[i].toLocaleString()}</b>
      </div>
    `).join('');
  }

  const categoriesChart = $('confidenceChart');

  donut(
    categoriesChart,
    ['IP addresses', 'Domains / URLs', 'File hashes'],
    categories,
    ['#8b7cff', '#4da3ff', '#48d6a0']
  );
}

function makeRow(item, recent = false) {
  const source = escapeHTML(item.source || 'GitHub CSV');

  if (recent) {
    return `
      <tr>
        <td class="ioc-value">${escapeHTML(item.value)}</td>
        <td><span class="type-tag">${item.type}</span></td>
        <td>${source}</td>
        <td>—</td>
        <td>—</td>
        <td>GitHub</td>
      </tr>
    `;
  }

  return `
    <tr>
      <td class="ioc-value">${escapeHTML(item.value)}</td>
      <td><span class="type-tag">${item.type}</span></td>
      <td>${source}</td>
      <td>—</td>
      <td>—</td>
      <td>
        <button class="btn btn-secondary btn-small edit-ioc"
          data-key="${escapeHTML(keyOf(item))}">
          Edit
        </button>
        <button class="btn btn-secondary btn-small delete-ioc"
          data-key="${escapeHTML(keyOf(item))}">
          Delete
        </button>
      </td>
    </tr>
  `;
}

function renderRows(list) {
  const body = $('iocTable');
  const recent = $('recentTable');

  if (body) {
    body.innerHTML = list.map(x => makeRow(x)).join('') ||
      '<tr><td colspan="6" class="empty-cell">No indicators found.</td></tr>';
  }

  if (recent) {
    recent.innerHTML = list.slice(0, 8)
      .map(x => makeRow(x, true)).join('') ||
      '<tr><td colspan="6">No indicators loaded.</td></tr>';
  }

  const count = $('resultCount');

  if (count) {
    count.textContent =
      `Showing ${list.length.toLocaleString()} of ${allIOCs.length.toLocaleString()} unique indicators`;
  }

  body?.querySelectorAll('.edit-ioc').forEach(button => {
    button.addEventListener('click', () => editIOC(button.dataset.key));
  });

  body?.querySelectorAll('.delete-ioc').forEach(button => {
    button.addEventListener('click', () => deleteIOC(button.dataset.key));
  });
}

function updateDashboard() {
  const total = allIOCs.length;

  $('totalIocs').textContent = total.toLocaleString();

  $('ipCount').textContent =
    (countType('IPv4') + countType('IPv6')).toLocaleString();

  $('networkCount').textContent =
    (countType('Domain') + countType('URL')).toLocaleString();

  $('hashCount').textContent =
    (countType('MD5') + countType('SHA1') + countType('SHA256')).toLocaleString();

  $('datasetUniqueCount').textContent = total.toLocaleString();

  renderCharts();

  const notice = $('dataNotice');

  if (notice) {
    notice.textContent =
      `${total.toLocaleString()} unique indicators loaded directly from GitHub.`;
  }
}

function updateDatasetPanel() {
  const tbody = $('datasetFileTable');

  const counts = {
    ips: datasetCounts.ips || 0,
    domains: datasetCounts.domains || 0,
    hashes: datasetCounts.hashes || 0
  };

  if (tbody) {
    tbody.innerHTML = datasetFiles.map(file => `
      <tr>
        <td>${file.file}</td>
        <td>${file.purpose}</td>
        <td>${counts[file.key].toLocaleString()}</td>
        <td><span class="status-pill connected">GitHub synced</span></td>
      </tr>
    `).join('') + `
      <tr>
        <td><b>Unique inventory</b></td>
        <td>After duplicate removal</td>
        <td>${allIOCs.length.toLocaleString()}</td>
        <td><span class="status-pill connected">Ready</span></td>
      </tr>
    `;
  }

  [
    ['domains', counts.domains],
    ['ips', counts.ips],
    ['hashes', counts.hashes]
  ].forEach(([key, count]) => {
    const el = $(key + 'Count');
    const status = $(key + 'Status');

    if (el) el.textContent = count.toLocaleString();

    if (status) {
      status.textContent = 'Synced';
      status.className = 'status-pill connected';
    }
  });

  if ($('datasetLoadState')) {
    $('datasetLoadState').textContent = 'Connected';
  }

  if ($('datasetLoadDetail')) {
    $('datasetLoadDetail').textContent = 'Live GitHub CSV inventory';
  }

  if ($('datasetStatus')) {
    $('datasetStatus').textContent =
      `GitHub synchronization successful. ${allIOCs.length} unique records loaded.`;
  }
}

function filterRows() {
  const q = $('searchInput')?.value.trim().toLowerCase() || '';
  const type = $('typeFilter')?.value || '';

  visibleIOCs = allIOCs.filter(item =>
    (!q || `${item.value} ${item.type} ${item.source}`.toLowerCase().includes(q)) &&
    (!type || item.type === type)
  );

  renderRows(visibleIOCs);
}

async function loadDatasets() {
  if (loading) return;

  loading = true;

  if ($('datasetStatus')) {
    $('datasetStatus').textContent = 'Connecting to GitHub datasets...';
  }

  try {
    const data = await apiRequest('GET');

    datasetCounts = data.counts || {};

    allIOCs = (data.all || [])
      .map(normalizeIOC)
      .filter(Boolean);

    const unique = new Map();

    allIOCs.forEach(item => {
      if (!unique.has(keyOf(item))) unique.set(keyOf(item), item);
    });

    allIOCs = [...unique.values()].sort(
      (a, b) => a.type.localeCompare(b.type) ||
        a.value.localeCompare(b.value)
    );

    updateDashboard();
    updateDatasetPanel();
    filterRows();

  } catch (err) {
    console.error('IntelOps GitHub loading error:', err);

    if ($('datasetStatus')) {
      $('datasetStatus').textContent =
        `GitHub connection failed: ${err.message}`;
    }

    if ($('datasetLoadState')) {
      $('datasetLoadState').textContent = 'Connection error';
    }

    if ($('datasetLoadDetail')) {
      $('datasetLoadDetail').textContent = 'Check Worker configuration and GitHub access.';
    }

    if ($('ipsStatus')) {
      $('ipsStatus').textContent = 'Error';
      $('ipsStatus').className = 'status-pill pending';
    }
  } finally {
    loading = false;
  }
}

function validIOC(type, value) {
  const v = value.trim();

  if (!v) return 'Enter an IOC value.';

  if (type === 'MD5' && !/^[a-f0-9]{32}$/i.test(v))
    return 'MD5 must contain 32 hexadecimal characters.';

  if (type === 'SHA1' && !/^[a-f0-9]{40}$/i.test(v))
    return 'SHA1 must contain 40 hexadecimal characters.';

  if (type === 'SHA256' && !/^[a-f0-9]{64}$/i.test(v))
    return 'SHA256 must contain 64 hexadecimal characters.';

  if (type === 'IPv4' &&
    !/^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/.test(v))
    return 'Enter a valid IPv4 address.';

  if (type === 'IPv6') {
    try {
      new URL(`http://[${v}]/`);
    } catch (_) {
      return 'Enter a valid IPv6 address.';
    }
  }

  if (type === 'Domain' &&
    !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v))
    return 'Enter a valid domain name.';

  if (type === 'URL') {
    try {
      const u = new URL(v);
      if (!['http:', 'https:'].includes(u.protocol)) throw 0;
    } catch (_) {
      return 'Enter a complete HTTP or HTTPS URL.';
    }
  }

  return '';
}

async function addIOC(event) {
  event.preventDefault();

  const type = $('newType').value;
  const value = $('newValue').value.trim();

  const validation = validIOC(type, value);

  if (validation) {
    setMessage(validation, 'error');
    return;
  }

  if (allIOCs.some(x =>
    x.type === type && x.value.toLowerCase() === value.toLowerCase()
  )) {
    setMessage('This IOC already exists. Duplicate not added.', 'error');
    return;
  }

  const button = $('addIOCForm').querySelector('[type="submit"]');
  button.disabled = true;

  try {
    await apiRequest('POST', {
      type,
      value
    });

    $('addIOCForm').reset();

    setMessage('IOC successfully saved to GitHub.', 'success');

    await loadDatasets();

  } catch (err) {
    setMessage(err.message, 'error');
  } finally {
    button.disabled = false;
  }
}

async function editIOC(key) {
  const item = allIOCs.find(x => keyOf(x) === key);

  if (!item) return;

  const newValue = prompt(
    `Edit ${item.type} value:`,
    item.value
  );

  if (newValue === null) return;

  const value = newValue.trim();
  const validation = validIOC(item.type, value);

  if (validation) {
    alert(validation);
    return;
  }

  try {
    await apiRequest('PUT', {
      oldType: item.type,
      oldValue: item.value,
      type: item.type,
      value
    });

    alert('IOC successfully updated in GitHub.');
    await loadDatasets();

  } catch (err) {
    alert(`Update failed: ${err.message}`);
  }
}

async function deleteIOC(key) {
  const item = allIOCs.find(x => keyOf(x) === key);

  if (!item) return;

  if (!confirm(
    `Are you sure you want to delete ${item.value} from GitHub?`
  )) return;

  try {
    await apiRequest('DELETE', {
      type: item.type,
      value: item.value
    });

    alert('IOC successfully deleted from GitHub.');
    await loadDatasets();

  } catch (err) {
    alert(`Delete failed: ${err.message}`);
  }
}

function exportCSV() {
  const rows = [
    ['indicator', 'type', 'source'],
    ...visibleIOCs.map(x => [
      x.value,
      x.type,
      x.source || 'GitHub'
    ])
  ];

  const csv = rows.map(row =>
    row.map(value =>
      `"${String(value).replace(/"/g, '""')}"`
    ).join(',')
  ).join('\r\n');

  const blob = new Blob([csv], {
    type: 'text/csv;charset=utf-8;'
  });

  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');

  a.href = url;
  a.download = 'intelops-ioc-inventory.csv';

  document.body.appendChild(a);
  a.click();
  a.remove();

  URL.revokeObjectURL(url);
}

function addAdminButton() {
  const panel = document.querySelector('.add-panel');
  if (!panel || $('adminKeyBtn')) return;

  const button = document.createElement('button');

  button.id = 'adminKeyBtn';
  button.type = 'button';
  button.className = 'btn btn-secondary';
  button.textContent = 'Set GitHub Admin Key';

  button.addEventListener('click', setAdminKey);

  panel.querySelector('.panel-head')?.appendChild(button);
}

function initialize() {
  $('addIOCForm')?.addEventListener('submit', addIOC);

  $('searchInput')?.addEventListener('input', filterRows);
  $('typeFilter')?.addEventListener('change', filterRows);

  $('reloadDatasetsBtn')?.addEventListener('click', loadDatasets);
  $('refreshBtn')?.addEventListener('click', loadDatasets);

  $('exportBtn')?.addEventListener('click', exportCSV);
  $('exportBtn2')?.addEventListener('click', exportCSV);

  addAdminButton();

  const pages = [...document.querySelectorAll('.page')];
  const links = [...document.querySelectorAll('.nav-link')];

  function showPage(id) {
    if (!pages.some(p => p.id === id)) id = 'overview';

    pages.forEach(p => p.classList.toggle('active', p.id === id));

    links.forEach(a =>
      a.classList.toggle('active', a.dataset.page === id)
    );

    if ($('pageName')) {
      $('pageName').textContent =
        links.find(a => a.dataset.page === id)?.textContent.trim() ||
        'SOC Overview';
    }

    $('sidebar')?.classList.remove('open');

    if (location.hash !== `#${id}`) {
      history.replaceState(null, '', `#${id}`);
    }
  }

  links.forEach(a => {
    a.addEventListener('click', event => {
      event.preventDefault();
      showPage(a.dataset.page);
    });
  });

  $('menuBtn')?.addEventListener('click', () => {
    $('sidebar')?.classList.toggle('open');
  });

  window.addEventListener('hashchange', () => {
    showPage(location.hash.slice(1) || 'overview');
  });

  if (location.hash) {
    showPage(location.hash.slice(1));
  }

  loadDatasets();

  // Refresh the GitHub inventory periodically.
  setInterval(loadDatasets, 60000);
}

initialize();
