(function () {
  'use strict';

  var FALLBACK = {
    'web.title': 'Limnium vault',
    'web.access_token': 'Access token',
    'web.open_vault': 'Open vault',
    'web.read_only': 'Read-only access',
    'web.versions': 'Versions',
    'web.download': 'Download',
    'web.no_preview': 'No text preview for this file',
    'web.search_hint': 'Search files across snapshots',
    'nav.explorer': 'Explore',
    'overview.snapshots': 'SNAPSHOTS',
    'message.search_panel_title': 'Search snapshots',
    'action.refresh_logs': 'Refresh'
  };

  var strings = {};
  var locale = 'en';
  var state = {
    token: sessionStorage.getItem('limnium-token') || '',
    seq: null,
    path: ''
  };

  function $(id) { return document.getElementById(id); }

  function t(key) {
    return strings[key] || FALLBACK[key] || key;
  }

  function applyI18n() {
    document.documentElement.lang = locale;
    document.title = t('web.title');
    document.querySelectorAll('[data-i18n]').forEach(function (el) {
      el.textContent = t(el.getAttribute('data-i18n'));
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach(function (el) {
      el.setAttribute('placeholder', t(el.getAttribute('data-i18n-placeholder')));
    });
  }

  function loadLocale(code) {
    locale = code;
    return fetch('/ui/api/i18n?locale=' + encodeURIComponent(code))
      .then(function (res) { return res.ok ? res.json() : null; })
      .then(function (data) {
        strings = (data && data.strings) || {};
        if (data && data.locale) { locale = data.locale; }
      })
      .catch(function () { strings = {}; })
      .then(applyI18n);
  }

  function setStatus(message) {
    $('status').textContent = message || '';
  }

  function formatSize(bytes) {
    var n = Number(bytes) || 0;
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (n >= 1024 && i < units.length - 1) { n = n / 1024; i += 1; }
    return (i === 0 ? n : n.toFixed(1)) + ' ' + units[i];
  }

  function formatTime(ms) {
    try { return new Date(Number(ms)).toLocaleString(); }
    catch (e) { return String(ms); }
  }

  function api(path) {
    return fetch(path, { headers: { Authorization: 'Bearer ' + state.token } })
      .then(function (res) {
        if (res.status === 401) { showLogin('Access token rejected — check it and try again.'); throw new Error('unauthorized'); }
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (!res.ok) { throw new Error((data && data.error) || ('HTTP ' + res.status)); }
          return data;
        });
      });
  }

  function showLogin(message) {
    $('app').hidden = true;
    $('login').hidden = false;
    $('login-error').textContent = message || '';
  }

  function showApp() {
    $('login').hidden = true;
    $('app').hidden = false;
    $('login-error').textContent = '';
  }

  function loadSnapshots() {
    return api('/ui/api/snapshots').then(function (data) {
      var select = $('snapshot');
      select.replaceChildren();
      var snaps = data.snapshots || [];
      snaps.forEach(function (snap) {
        var option = document.createElement('option');
        option.value = String(snap.seq);
        option.textContent = '#' + snap.seq + ' · ' + (snap.tag || '') + ' · ' + formatTime(snap.created_ms);
        select.appendChild(option);
      });
      if (!snaps.length) { setStatus('No snapshots in this vault.'); return; }
      var wanted = state.seq !== null ? String(state.seq) : String(snaps[snaps.length - 1].seq);
      select.value = wanted;
      state.seq = Number(select.value);
      return loadTree(state.path);
    }).catch(function (error) { if (error.message !== 'unauthorized') { setStatus(error.message); } });
  }

  function renderBreadcrumb(path) {
    var nav = $('breadcrumb');
    nav.replaceChildren();
    var parts = path ? path.split('/') : [];
    var root = document.createElement('button');
    root.type = 'button';
    root.textContent = '/';
    root.addEventListener('click', function () { navigate(''); });
    nav.appendChild(root);
    var acc = '';
    parts.forEach(function (part, index) {
      acc = acc ? acc + '/' + part : part;
      var current = acc;
      var button = document.createElement('button');
      button.type = 'button';
      button.textContent = part;
      if (index === parts.length - 1) { button.setAttribute('aria-current', 'page'); }
      button.addEventListener('click', function () { navigate(current); });
      nav.appendChild(button);
    });
  }

  function navigate(path) {
    state.path = path;
    return loadTree(path);
  }

  function loadTree(path) {
    renderBreadcrumb(path);
    setStatus('Loading…');
    var url = '/ui/api/tree?seq=' + encodeURIComponent(state.seq) + '&path=' + encodeURIComponent(path);
    return api(url).then(function (report) {
      var body = $('listing').querySelector('tbody');
      body.replaceChildren();
      var entries = (report.entries || []).slice().sort(function (a, b) {
        var aDir = String(a.kind).toLowerCase().indexOf('dir') >= 0;
        var bDir = String(b.kind).toLowerCase().indexOf('dir') >= 0;
        if (aDir !== bDir) { return aDir ? -1 : 1; }
        return a.path.localeCompare(b.path);
      });
      entries.forEach(function (row) {
        var tr = document.createElement('tr');
        var nameCell = document.createElement('td');
        nameCell.className = 'name';
        var sizeCell = document.createElement('td');
        sizeCell.className = 'size';
        sizeCell.textContent = formatSize(row.size);
        var actions = document.createElement('td');
        actions.className = 'actions';
        var isDir = String(row.kind).toLowerCase().indexOf('dir') >= 0;
        var label = row.path.split('/').pop() || row.path;

        if (isDir) {
          var open = document.createElement('button');
          open.type = 'button';
          open.textContent = label + '/';
          open.addEventListener('click', function () { navigate(row.path); });
          nameCell.appendChild(open);
        } else {
          nameCell.textContent = label;
          var preview = document.createElement('button');
          preview.type = 'button';
          preview.textContent = 'Preview';
          preview.addEventListener('click', function () { previewFile(state.seq, row.path); });
          var download = document.createElement('button');
          download.type = 'button';
          download.textContent = t('web.download');
          download.addEventListener('click', function () {
            downloadFile('/ui/api/file?seq=' + encodeURIComponent(state.seq) + '&path=' + encodeURIComponent(row.path), label);
          });
          var versions = document.createElement('button');
          versions.type = 'button';
          versions.textContent = t('web.versions');
          versions.addEventListener('click', function () { showVersions(row.path); });
          actions.appendChild(preview);
          actions.appendChild(download);
          actions.appendChild(versions);
        }
        tr.appendChild(nameCell);
        tr.appendChild(sizeCell);
        tr.appendChild(actions);
        body.appendChild(tr);
      });
      setStatus(entries.length + ' item(s) in /' + path);
      return report;
    }).catch(function (error) { if (error.message !== 'unauthorized') { setStatus(error.message); } });
  }

  function previewFile(seq, path) {
    var card = $('preview-card');
    card.hidden = false;
    $('preview-meta').textContent = '#' + seq + ' · ' + path;
    $('preview').textContent = '';
    setStatus('Loading preview…');
    return api('/ui/api/text?seq=' + encodeURIComponent(seq) + '&path=' + encodeURIComponent(path))
      .then(function (data) {
        $('preview').textContent = data.text;
        $('preview-meta').textContent = '#' + data.seq + ' · ' + data.path + ' · ' + formatSize(data.size) + (data.truncated ? ' · preview truncated' : '');
        setStatus('');
      })
      .catch(function (error) {
        if (error.message === 'unauthorized') { return; }
        if (String(error.message).indexOf('no text preview') >= 0) {
          $('preview').textContent = t('web.no_preview');
        } else {
          $('preview').textContent = error.message;
        }
        setStatus('');
      });
  }

  function showVersions(path) {
    var card = $('versions-card');
    card.hidden = false;
    var list = $('versions');
    list.replaceChildren();
    setStatus('Loading versions…');
    return api('/ui/api/versions?path=' + encodeURIComponent(path))
      .then(function (report) {
        var versions = (report.versions || []).slice().reverse();
        versions.forEach(function (version) {
          var li = document.createElement('li');
          var text = document.createElement('span');
          text.textContent = '#' + version.first_seq + '–' + version.last_seq + ' · ' + formatTime(version.last_seen_ms) + ' · ' + formatSize(version.size) + ' · ' + String(version.change || '');
          var button = document.createElement('button');
          button.type = 'button';
          button.textContent = 'Preview #' + version.first_seq;
          button.addEventListener('click', function () { previewFile(version.first_seq, path); });
          li.appendChild(text);
          li.appendChild(button);
          list.appendChild(li);
        });
        setStatus(versions.length + ' version(s) for ' + path);
      })
      .catch(function (error) { if (error.message !== 'unauthorized') { setStatus(error.message); } });
  }

  function filenameFromDisposition(res, fallback) {
    var header = res.headers.get('Content-Disposition') || '';
    var match = /filename="([^"]+)"/.exec(header);
    return match ? match[1] : fallback;
  }

  function downloadRequest(url, fallbackName) {
    setStatus('Preparing download…');
    return fetch(url, { headers: { Authorization: 'Bearer ' + state.token } })
      .then(function (res) {
        if (res.status === 401) { showLogin('Access token rejected — check it and try again.'); throw new Error('unauthorized'); }
        if (!res.ok) {
          return res.json().catch(function () { return {}; }).then(function (data) {
            throw new Error((data && data.error) || ('HTTP ' + res.status));
          });
        }
        var name = filenameFromDisposition(res, fallbackName);
        return res.blob().then(function (blob) { return { blob: blob, name: name }; });
      })
      .then(function (result) {
        var link = document.createElement('a');
        var objectUrl = URL.createObjectURL(result.blob);
        link.href = objectUrl;
        link.download = result.name;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(function () { URL.revokeObjectURL(objectUrl); }, 10000);
        setStatus('Downloaded ' + result.name + ' (' + formatSize(result.blob.size) + ')');
      })
      .catch(function (error) { if (error.message !== 'unauthorized') { setStatus(error.message); } });
  }

  function downloadFile(url, fallbackName) { return downloadRequest(url, fallbackName); }

  function downloadArchive(format) {
    var url = '/ui/api/download?seq=' + encodeURIComponent(state.seq) + '&path=' + encodeURIComponent(state.path) + '&format=' + format;
    return downloadRequest(url, 'limnium-' + state.seq + '.' + format);
  }

  function runSearch(term) {
    var list = $('search-results');
    list.replaceChildren();
    setStatus('Searching…');
    var url = '/ui/api/search?q=' + encodeURIComponent(term) + '&limit=100';
    return api(url).then(function (report) {
      var hits = report.hits || [];
      hits.forEach(function (hit) {
        var li = document.createElement('li');
        var button = document.createElement('button');
        button.type = 'button';
        button.textContent = hit.path + ' · #' + hit.last_seq + ' · ' + formatSize(hit.size);
        button.addEventListener('click', function () {
          state.seq = hit.last_seq;
          var select = $('snapshot');
          if (Array.from(select.options).some(function (opt) { return Number(opt.value) === hit.last_seq; })) { select.value = String(hit.last_seq); }
          var slash = hit.path.lastIndexOf('/');
          var directory = slash > 0 ? hit.path.slice(0, slash) : '';
          navigate(directory);
          if (String(hit.kind).toLowerCase().indexOf('dir') < 0) { previewFile(hit.last_seq, hit.path); }
        });
        li.appendChild(button);
        list.appendChild(li);
      });
      setStatus(hits.length + ' result(s) for “' + term + '”');
    }).catch(function (error) { if (error.message !== 'unauthorized') { setStatus(error.message); } });
  }

  function bind() {
    $('locale').value = locale;
    $('locale').addEventListener('change', function (event) { loadLocale(event.target.value); });

    $('token-form').addEventListener('submit', function (event) {
      event.preventDefault();
      state.token = $('token').value.trim();
      if (!state.token) { return; }
      api('/ui/api/snapshots').then(function () {
        sessionStorage.setItem('limnium-token', state.token);
        showApp();
        return loadSnapshots();
      }).catch(function (error) {
        if (error.message !== 'unauthorized') { $('login-error').textContent = error.message; }
      });
    });

    $('snapshot').addEventListener('change', function (event) {
      state.seq = Number(event.target.value);
      loadTree(state.path);
    });
    $('refresh').addEventListener('click', function () { loadSnapshots(); });
    $('search-form').addEventListener('submit', function (event) {
      event.preventDefault();
      var term = $('search').value.trim();
      if (term) { runSearch(term); }
    });
    $('download-zip').addEventListener('click', function () { downloadArchive('zip'); });
    $('download-tar').addEventListener('click', function () { downloadArchive('tar'); });
  }

  function start() {
    var preferred = (navigator.language || 'en').toLowerCase();
    var initial = 'en';
    Array.from($('locale').options).forEach(function (option) {
      if (preferred.indexOf(option.value.toLowerCase()) === 0) { initial = option.value; }
    });
    $('locale').value = initial;
    bind();
    loadLocale(initial).then(function () {
      if (state.token) {
        return api('/ui/api/snapshots').then(function () { showApp(); return loadSnapshots(); })
          .catch(function (error) { if (error.message !== 'unauthorized') { showLogin(error.message); } });
      }
      showLogin('');
      return null;
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
