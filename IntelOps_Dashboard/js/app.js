
'use strict';

/*
 * IntelOps simple mode
 * Permanent records: public GitHub CSV files (read only)
 * Website-added records: sessionStorage (temporary for this tab)
 * No GitHub token, admin key, or write-back API required.
 */

const TYPES = ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA1', 'SHA256'];
const TEMP_KEY = 'intelops_temporary_iocs_v1';

const DATASETS = [
  {
    key: 'ips',
    file: 'ips.csv',
    url: 'https://raw.githubusercontent.com/Camel166/intelops/main/IntelOps_Dashboard/datasets/ips.csv',
    purpose: 'IPv4 and IPv6 indicators'
  },
  {
    key: 'domains',
    file: 'domains.csv',
    url: 'https://raw.githubusercontent.com/Camel166/intelops/main/IntelOps_Dashboard/datasets/domains.csv',
    purpose: 'Domain indicators'
  },
  {
    key: 'hashes',
    file: 'hashes.csv',
    url: 'https://raw.githubusercontent.com/Camel166/intelops/main/IntelOps_Dashboard/datasets/hashes.csv',
    purpose: 'File hashes'
  }
];

const $ = id => document.getElementById(id);

let githubIOCs = [];
let temporaryIOCs = [];
let allIOCs = [];
let visibleIOCs = [];
let datasetCounts = {};
let loading = false;

function escapeHTML(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  })[char]);
}

function normalizeType(value) {
  const type = String(value || '').trim().toLowerCase();
  const map = {
    ipv4: 'IPv4',
    ipv6: 'IPv6',
    domain: 'Domain',
    url: 'URL',
    md5: 'MD5',
    sha1: 'SHA1',
    sha256: 'SHA256'
  };
  return map[type] || '';
}

function itemKey(item) {
  return `${item.type}|${String(item.value).trim().toLowerCase()}`;
}

function readTemporaryIOCs() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(TEMP_KEY) || '[]');
    return Array.isArray(saved) ? saved : [];
  } catch {
    return [];
  }
}

function saveTemporaryIOCs() {
  sessionStorage.setItem(TEMP_KEY, JSON.stringify(temporaryIOCs));
}

function parseCSV(text, source) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  const records = [];

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;

    // The project CSV files use the simple two-column type,value format.
    const comma = line.indexOf(',');
    if (comma < 0) continue;

    const rawType = line.slice(0, comma).trim().replace(/^"|"$/g, '');
    const rawValue = line.slice(comma + 1).trim().replace(/^"|"$/g, '');
    const type = normalizeType(rawType);
    const value = rawValue.trim();

    if (type && value) {
      records.push({
        type,
        value,
        source,
        custom: false
      });
    }
  }

  return records;
}

function rebuildInventory() {
  const unique = new Map();

  [...githubIOCs, ...temporaryIOCs].forEach(item => {
    if (item && TYPES.includes(item.type) && item.value) {
      const key = itemKey(item);
      if (!unique.has(key)) unique.set(key, item);
    }
  });

  allIOCs = [...unique.values()].sort((a, b) =>
    a.type.localeCompare(b.type) || a.value.localeCompare(b.value)
  );

  updateDashboard();
  updateDatasetPanel();
  filterRows();
}

function countType(type) {
  return allIOCs.filter(item => item.type === type).length;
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

  function donut(element, labels, values, colors) {
    if (!element) return;

    const total = values.reduce((sum, value) => sum + value, 0);
    let cursor = 0;

    const segments = values.map((value, index) => {
      const start = cursor;
      cursor += total ? (100 * value / total) : 0;
      return `${colors[index]} ${start}% ${cursor}%`;
    });

    element.innerHTML = `
      <div class="donut-ring" style="background:${
        total
          ? `conic-gradient(${segments.join(',')})`
          : 'conic-gradient(#293650 0% 100%)'
      }">
        <div class="donut-center">
          <strong>${total.toLocaleString()}</strong>
          <small>Unique IOCs</small>
        </div>
      </div>
      <div class="offline-legend">
        ${labels.map((label, index) => `
          <span>
            <i style="background:${colors[index]}"></i>
            ${escapeHTML(label)}
            <b>${values[index].toLocaleString()}</b>
          </span>
        `).join('')}
      </div>
    `;
  }

  donut($('typeChart'), TYPES, counts, palette);

  const bars = $('sourceChart');
  if (bars) {
    const max = Math.max(1, ...counts);
    bars.innerHTML = TYPES.map((label, index) => `
      <div class="bar-line">
        <span>${label}</span>
        <div class="bar-track">
          <i style="width:${counts[index] / max * 100}%;background:${palette[index]}"></i>
        </div>
        <b>${counts[index].toLocaleString()}</b>
      </div>
    `).join('');
  }

  donut(
    $('confidenceChart'),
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
        <td><span class="type-tag">${escapeHTML(item.type)}</span></td>
        <td>${source}</td>
        <td>—</td>
        <td>—</td>
        <td>${item.custom ? 'Temporary' : 'GitHub CSV'}</td>
      </tr>
    `;
  }

  const actions = item.custom
    ? `<button class="btn btn-secondary btn-small edit-ioc" data-key="${escapeHTML(itemKey(item))}">Edit</button>
       <button class="btn btn-secondary btn-small delete-ioc" data-key="${escapeHTML(itemKey(item))}">Delete</button>`
    : '<span class="muted">GitHub record</span>';

  return `
    <tr>
      <td class="ioc-value">${escapeHTML(item.value)}</td>
      <td><span class="type-tag">${escapeHTML(item.type)}</span></td>
      <td>${source}</td>
      <td>—</td>
      <td>—</td>
      <td>${actions}</td>
    </tr>
  `;
}

function renderRows(list) {
  const body = $('iocTable');
  const recent = $('recentTable');

  if (body) {
    body.innerHTML = list.map(item => makeRow(item)).join('') ||
      '<tr><td colspan="6" class="empty-cell">No indicators match your search.</td></tr>';
  }

  if (recent) {
    recent.innerHTML = list.slice(0, 8).map(item => makeRow(item, true)).join('') ||
      '<tr><td colspan="6">No indicators loaded.</td></tr>';
  }

  if ($('resultCount')) {
    $('resultCount').textContent =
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

  if ($('totalIocs')) $('totalIocs').textContent = total.toLocaleString();
  if ($('ipCount')) $('ipCount').textContent =
    (countType('IPv4') + countType('IPv6')).toLocaleString();
  if ($('networkCount')) $('networkCount').textContent =
    (countType('Domain') + countType('URL')).toLocaleString();
  if ($('hashCount')) $('hashCount').textContent =
    (countType('MD5') + countType('SHA1') + countType('SHA256')).toLocaleString();
  if ($('datasetUniqueCount')) $('datasetUniqueCount').textContent = total.toLocaleString();

  renderCharts();

  if ($('dataNotice')) {
    $('dataNotice').textContent =
      `${total.toLocaleString()} unique indicators loaded. GitHub CSV records plus temporary entries in this tab.`;
  }
}

function updateDatasetPanel() {
  const counts = {
    ips: datasetCounts.ips || 0,
    domains: datasetCounts.domains || 0,
    hashes: datasetCounts.hashes || 0
  };

  if ($('datasetFileTable')) {
    $('datasetFileTable').innerHTML = DATASETS.map(dataset => `
      <tr>
        <td>${dataset.file}</td>
        <td>${dataset.purpose}</td>
        <td>${counts[dataset.key].toLocaleString()}</td>
        <td><span class="status-pill connected">Loaded</span></td>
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
    if ($(key + 'Count')) $(key + 'Count').textContent = count.toLocaleString();
    if ($(key + 'Status')) {
      $(key + 'Status').textContent = 'Loaded';
      $(key + 'Status').className = 'status-pill connected';
    }
  });

  if ($('datasetLoadState')) $('datasetLoadState').textContent = 'Connected';
  if ($('datasetLoadDetail')) $('datasetLoadDetail').textContent = 'Public GitHub CSV files';
  if ($('datasetStatus')) {
    $('datasetStatus').textContent =
      `GitHub datasets loaded successfully. ${allIOCs.length.toLocaleString()} unique indicators are available.`;
  }
}

function filterRows() {
  const query = $('searchInput')?.value.trim().toLowerCase() || '';
  const type = $('typeFilter')?.value || '';

  visibleIOCs = allIOCs.filter(item =>
    (!query || `${item.value} ${item.type} ${item.source}`.toLowerCase().includes(query)) &&
    (!type || item.type === type)
  );

  renderRows(visibleIOCs);
}

async function loadDatasets() {
  if (loading) return;
  loading = true;

  if ($('datasetStatus')) $('datasetStatus').textContent = 'Loading latest GitHub CSV files…';
  if ($('datasetLoadState')) $('datasetLoadState').textContent = 'Loading';

  try {
    const results = await Promise.all(DATASETS.map(async dataset => {
      const response = await fetch(`${dataset.url}?t=${Date.now()}`, {
        cache: 'no-store'
      });

      if (!response.ok) {
        throw new Error(`Could not load ${dataset.file} (${response.status})`);
      }

      const text = await response.text();
      return {
        key: dataset.key,
        records: parseCSV(text, dataset.file)
      };
    }));

    githubIOCs = [];
    datasetCounts = {};

    results.forEach(result => {
      datasetCounts[result.key] = result.records.length;
      githubIOCs.push(...result.records);
    });

    temporaryIOCs = readTemporaryIOCs();
    rebuildInventory();

  } catch (error) {
    console.error('IntelOps dataset loading error:', error);
    if ($('datasetStatus')) {
      $('datasetStatus').textContent = `Dataset loading failed: ${error.message}`;
    }
    if ($('datasetLoadState')) $('datasetLoadState').textContent = 'Connection error';
    if ($('datasetLoadDetail')) $('datasetLoadDetail').textContent = 'Check the GitHub CSV links and try refreshing.';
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
    } catch {
      return 'Enter a valid IPv6 address.';
    }
  }

  if (type === 'Domain' &&
      !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v))
    return 'Enter a valid domain name.';

  if (type === 'URL') {
    try {
      const url = new URL(v);
      if (!['http:', 'https:'].includes(url.protocol)) throw new Error();
    } catch {
      return 'Enter a complete HTTP or HTTPS URL.';
    }
  }

  return '';
}

function setFormMessage(message, kind = '') {
  if (!$('formMessage')) return;
  $('formMessage').textContent = message;
  $('formMessage').className = `form-message ${kind}`;
}

function addIOC(event) {
  event.preventDefault();

  const type = $('newType').value;
  const value = $('newValue').value.trim();
  const source = $('newSource')?.value.trim() || 'Added on website';

  const error = validIOC(type, value);
  if (error) {
    setFormMessage(error, 'error');
    return;
  }

  if (allIOCs.some(item =>
    item.type === type && item.value.toLowerCase() === value.toLowerCase()
  )) {
    setFormMessage('This IOC already exists.', 'error');
    return;
  }

  temporaryIOCs.push({
    type,
    value,
    source,
    custom: true,
    addedAt: new Date().toISOString()
  });

  saveTemporaryIOCs();
  $('addIOCForm').reset();
  rebuildInventory();

  setFormMessage('Added temporarily. This entry will remain in this tab until you close it.', 'success');
}

function editIOC(key) {
  const item = temporaryIOCs.find(entry => itemKey(entry) === key);
  if (!item) return;

  const updated = prompt('Edit temporary IOC value:', item.value);
  if (updated === null) return;

  const value = updated.trim();
  const error = validIOC(item.type, value);

  if (error) {
    alert(error);
    return;
  }

  if (allIOCs.some(entry =>
    itemKey(entry) !== key &&
    entry.type === item.type &&
    entry.value.toLowerCase() === value.toLowerCase()
  )) {
    alert('That IOC already exists.');
    return;
  }

  item.value = value;
  saveTemporaryIOCs();
  rebuildInventory();
}

function deleteIOC(key) {
  const item = temporaryIOCs.find(entry => itemKey(entry) === key);
  if (!item) return;

  if (!confirm(`Remove this temporary IOC from the dashboard?\n\n${item.value}`)) return;

  temporaryIOCs = temporaryIOCs.filter(entry => itemKey(entry) !== key);
  saveTemporaryIOCs();
  rebuildInventory();
}

function exportCSV() {
  const rows = [
    ['type', 'value', 'source', 'storage'],
    ...visibleIOCs.map(item => [
      item.type,
      item.value,
      item.source || '',
      item.custom ? 'Temporary browser entry' : 'GitHub CSV'
    ])
  ];

  const csv = rows.map(row =>
    row.map(value => `"${String(value).replace(/"/g, '""')}"`).join(',')
  ).join('\r\n');

  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');

  link.href = url;
  link.download = 'intelops-ioc-inventory.csv';
  document.body.appendChild(link);
  link.click();
  link.remove();

  URL.revokeObjectURL(url);
}

function initializeNavigation() {
  const pages = [...document.querySelectorAll('.page')];
  const links = [...document.querySelectorAll('.nav-link')];

  function showPage(id) {
    if (!pages.some(page => page.id === id)) id = 'overview';

    pages.forEach(page => page.classList.toggle('active', page.id === id));
    links.forEach(link => link.classList.toggle('active', link.dataset.page === id));

    if ($('pageName')) {
      $('pageName').textContent =
        links.find(link => link.dataset.page === id)?.textContent.trim() || 'SOC Overview';
    }

    $('sidebar')?.classList.remove('open');

    if (location.hash !== `#${id}`) {
      history.replaceState(null, '', `#${id}`);
    }
  }

  links.forEach(link => {
    link.addEventListener('click', event => {
      event.preventDefault();
      showPage(link.dataset.page);
    });
  });

  $('menuBtn')?.addEventListener('click', () => {
    $('sidebar')?.classList.toggle('open');
  });

  window.addEventListener('hashchange', () => {
    showPage(location.hash.slice(1) || 'overview');
  });

  showPage(location.hash.slice(1) || 'overview');
}

function initialize() {
  $('addIOCForm')?.addEventListener('submit', addIOC);
  $('searchInput')?.addEventListener('input', filterRows);
  $('typeFilter')?.addEventListener('change', filterRows);

  $('reloadDatasetsBtn')?.addEventListener('click', loadDatasets);
  $('refreshBtn')?.addEventListener('click', loadDatasets);

  $('exportBtn')?.addEventListener('click', exportCSV);
  $('exportBtn2')?.addEventListener('click', exportCSV);

  initializeNavigation();
  loadDatasets();

  // Refresh GitHub data once per minute.
  setInterval(loadDatasets, 60000);
}

initialize();
