'use strict';

// Draws the progress page from progress.json. It makes no other request and builds every element with textContent,
// so nothing in the data can become markup.
(function () {
  var CELL = 4096;

  function el(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    if (className) { node.className = className; }
    return node;
  }

  function number(n) { return Number(n).toLocaleString('en-GB'); }
  function percent(x) { return Number(x).toFixed(2) + '%'; }

  function tile(value, label) {
    var box = el('div', null, 'tile');
    box.appendChild(el('div', value, 'value'));
    box.appendChild(el('div', label, 'label'));
    return box;
  }

  function renderSummary(data) {
    var o = data.overall;
    var target = document.getElementById('summary');
    target.appendChild(tile(percent(o.matched_pct_bytes), 'of the program\'s code matched, by bytes'));
    target.appendChild(tile(number(o.matched) + ' of ' + number(o.program_functions),
      'functions matched (' + percent(o.matched_pct_functions) + ')'));
    target.appendChild(tile(number(o.matched_bytes) + ' of ' + number(o.program_bytes), 'bytes matched'));
  }

  function bar(share, className) {
    var box = el('span', null, 'bar');
    var fill = el('span', null, share > 0 ? className : 'none');
    fill.style.width = 100 * share + '%';
    box.appendChild(fill);
    return box;
  }

  function hex(address) { return '0x' + ('0000000' + address.toString(16)).slice(-8); }
  function plural(n, word) { return number(n) + ' ' + word + (n === 1 ? '' : 's'); }
  function reveal(id) { document.getElementById(id).hidden = false; }
  function repository(path) { return document.getElementById('repo').href + '/blob/main/' + path; }

  function link(text, path) {
    var node = el('a', text);
    node.href = repository(path);
    return node;
  }

  // The parts below need the tables of the repository. A report without them leaves these sections hidden.
  function renderParts(data) {
    if (!data.parts) { return; }
    var part = {};
    data.parts.forEach(function (p) { part[p.key] = p; });
    var body = document.querySelector('#parts tbody');
    data.parts.concat(data.made || []).forEach(function (p) {
      var row = el('tr');
      row.appendChild(el('td', p.label));
      row.appendChild(el('td', number(p.functions), 'num'));
      row.appendChild(el('td', number(p.bytes), 'num'));
      var cell = el('td', number(p.matched) + ' (' +
        percent(p.bytes ? 100 * p.matched_bytes / p.bytes : 0) + ')');
      cell.appendChild(bar(p.bytes ? p.matched_bytes / p.bytes : 0));
      row.appendChild(cell);
      row.appendChild(el('td', p.basis));
      body.appendChild(row);
    });
    var own = part.program;
    var passed = own.passed === null ? '' : ' Of these, ' + number(own.passed) + ' functions and ' + number(own.passed_bytes) +
      ' bytes also pass tools/check.py; the others use a class name that is not the one in the program.';
    document.getElementById('counting').textContent = 'The figures at the top count all code before the run-time library, ' +
      number(data.overall.program_bytes) + ' bytes. That takes in Microsoft\'s MFC (' + number(part.mfc.bytes) + ' bytes, linked ' +
      'into the program) and the data between functions. The program\'s own code alone is ' + number(own.bytes) + ' bytes: ' +
      number(own.matched) + ' functions and ' + number(own.matched_bytes) + ' bytes of it are matched, ' +
      percent(100 * own.matched_bytes / own.bytes) + ', the files with several functions included.' + passed;
    reveal('parts-section');
  }

  function fileName(file) { return file.name || 'Not assigned to a file'; }

  var STATE = ['open', 'in progress', 'matched'];
  var wanted = '';

  function isHit(f) {
    return wanted !== '' && (hex(f[0]).indexOf(wanted) >= 0 || (f[3] + ' ' + f[4]).toLowerCase().indexOf(wanted) >= 0);
  }

  function openFile(file) {
    var dialog = document.getElementById('file');
    var body = document.querySelector('#file-functions tbody');
    document.getElementById('file-name').textContent = fileName(file);
    document.getElementById('file-note').textContent = number(file.matched) + ' of ' + plural(file.count, 'function') +
      ' and ' + number(file.matched_bytes) + ' of ' + number(file.bytes) + ' bytes matched. Starts at ' + hex(file.start) + '.';
    body.textContent = '';
    file.functions.forEach(function (f) {
      var row = el('tr', null, isHit(f) ? 'hit' : '');
      row.appendChild(el('td')).appendChild(el('code', hex(f[0])));
      row.appendChild(el('td', number(f[1]), 'num'));
      var state = row.appendChild(el('td'));
      state.appendChild(f[5] ? link(STATE[f[2]], f[5]) : el('span', STATE[f[2]]));
      var name = row.appendChild(el('td'));
      name.appendChild(el('code', f[3]));
      if (f[4] && f[3].indexOf(f[4] + '::') !== 0) { name.appendChild(el('span', 'class ' + f[4], 'note')); }
      body.appendChild(row);
    });
    dialog.showModal();
    dialog.scrollTop = 0;
    document.getElementById('file-name').focus();
    window.history.replaceState(null, '', '#file=' + encodeURIComponent(file.name));
  }

  function renderFiles(data) {
    if (!data.modules) { return; }
    var target = document.getElementById('files');
    var blocks = [];
    var groups = [];
    data.parts.forEach(function (p) {
      var files = data.modules.filter(function (m) { return m.part === p.key; });
      if (!files.length) { return; }
      var group = el('details', null, 'part');
      group.open = p.key === 'program';
      group.appendChild(el('summary', p.label + ' (' + plural(files.length, 'file') + ')'));
      var box = group.appendChild(el('div', null, 'files'));
      files.forEach(function (file) {
        var block = el('button', null, 'file');
        block.type = 'button';
        block.style.flexBasis = Math.round(Math.max(136, 28 + 8.5 * file.name.length) + file.bytes / 40) + 'px';
        block.appendChild(el('span', fileName(file) + (file.name && !file.sure ? ' ?' : ''), 'name'));
        block.appendChild(el('span', number(file.bytes) + ' bytes, ' + number(file.matched) + ' of ' +
          number(file.count), 'size'));
        block.appendChild(bar(file.bytes ? file.matched_bytes / file.bytes : 0));
        block.addEventListener('click', function () { openFile(file); });
        box.appendChild(block);
        blocks.push({ node: block, file: file, group: group });
      });
      groups.push({ node: group, open: group.open });
      target.appendChild(group);
    });

    var find = document.getElementById('find');
    find.addEventListener('input', function () {
      wanted = find.value.trim().toLowerCase();
      var functions = 0;
      var files = 0;
      groups.forEach(function (g) { g.node.open = g.open; });
      blocks.forEach(function (b) {
        var hits = b.file.functions.filter(isHit).length;
        var show = wanted === '' || hits > 0 || b.file.name.toLowerCase().indexOf(wanted) >= 0;
        b.node.hidden = !show;
        if (wanted !== '' && show) { files += 1; functions += hits; b.group.open = true; }
      });
      document.getElementById('found').textContent = wanted === '' ? '' :
        plural(files, 'file') + ' with ' + plural(functions, 'function') + ' found. Open a file to see them marked.';
    });

    var dialog = document.getElementById('file');
    document.getElementById('file-close').addEventListener('click', function () { dialog.close(); });
    dialog.addEventListener('click', function (event) { if (event.target === dialog) { dialog.close(); } });
    dialog.addEventListener('close', function () { window.history.replaceState(null, '', window.location.pathname); });
    reveal('files-section');

    var asked = /^#file=(.+)$/.exec(window.location.hash);
    var name = asked && decodeURIComponent(asked[1]);
    data.modules.filter(function (m) { return name && m.name === name; }).slice(0, 1).forEach(openFile);
  }

  function renderHelp(data) {
    if (data.help && data.help.order.length) {
      document.getElementById('help-note').textContent = (data.help.from_queue ?
        'These source files come first in the work queue.' :
        'These source files have the least code left, so they are the quickest to finish.') +
        ' Open one to see its functions.';
      var list = document.getElementById('help');
      data.help.order.slice(0, 12).forEach(function (index) {
        var file = data.modules[index];
        var item = el('li');
        var button = el('button', file.name, 'link');
        button.type = 'button';
        button.addEventListener('click', function () { openFile(file); });
        item.appendChild(button);
        item.appendChild(el('span', plural(file.count - file.matched, 'function') + ' left, ' +
          number(file.bytes - file.matched_bytes) + ' bytes', 'note'));
        list.appendChild(item);
      });
      reveal('help-section');
    }
    if (data.documents && data.documents.length) {
      var line = document.getElementById('documents');
      line.appendChild(document.createTextNode('More to read: '));
      data.documents.forEach(function (d, i) {
        if (i) { line.appendChild(document.createTextNode(', ')); }
        line.appendChild(link(d[1], d[0]));
      });
      reveal('documents');
    }
  }

  function renderHistory(data) {
    var points = data.history || [];
    if (points.length < 2) { return; }
    var times = points.map(function (p) { return Date.parse(p[0]); });
    var first = times[0];
    var span = (times[times.length - 1] - first) || 1;
    var top = Math.max.apply(null, points.map(function (p) { return p[2]; })) || 1;
    var d = '';
    points.forEach(function (p, i) {
      var x = (10 + 980 * (times[i] - first) / span).toFixed(1);
      var y = (190 - 180 * p[2] / top).toFixed(1);
      d += i ? 'H' + x + 'V' + y : 'M' + x + ' ' + y;
    });
    document.getElementById('history-line').setAttribute('d', d);
    var last = points[points.length - 1];
    var sameDay = points[0][0].slice(0, 10) === last[0].slice(0, 10);
    function when(text) { return text.slice(0, 10) + (sameDay ? ' ' + text.slice(11, 16) : ''); }
    var target = document.getElementById('history');
    var ends = target.appendChild(el('div', null, 'ends note'));
    ends.appendChild(el('span', when(points[0][0]) + ': ' + number(points[0][2]) + ' bytes'));
    ends.appendChild(el('span', when(last[0]) + ': ' + number(last[2]) + ' bytes'));
    document.getElementById('history-note').textContent = 'The count at the top, from the commits of the repository: ' +
      plural(last[1], 'function') + ', ' + number(last[2]) + ' bytes at the last one.';
    reveal('history-section');
  }

  function renderBands(data) {
    var body = document.querySelector('#bands tbody');
    data.bands.forEach(function (band) {
      var row = el('tr');
      row.appendChild(el('td', band.label));
      row.appendChild(el('td', number(band.matched), 'num'));
      row.appendChild(el('td', number(band.total), 'num'));
      var cell = el('td');
      var bar = el('div', null, 'bar');
      var fill = el('span');
      fill.style.width = (band.total ? (100 * band.matched / band.total) : 0) + '%';
      bar.appendChild(fill);
      cell.appendChild(bar);
      row.appendChild(cell);
      body.appendChild(row);
    });
  }

  function renderFlags(data) {
    var list = document.getElementById('flags');
    data.flags.forEach(function (item) {
      var li = el('li');
      li.appendChild(el('code', item.flags));
      li.appendChild(document.createTextNode(': ' + number(item.count) + ' functions'));
      list.appendChild(li);
    });
  }

  function renderRegions(data) {
    if (data.parts) { return; } // the table of parts says it
    var r = data.regions;
    var section = document.getElementById('regions');
    section.appendChild(el('h2', 'What is not counted'));
    section.appendChild(el('p', 'The Borland run-time library (' + number(r.library.functions) + ' functions) and ' +
      'the import thunks (' + number(r.thunks.functions) + ' functions) are not the program\'s own code, so they ' +
      'are left out of the ' +
      'totals above. The program\'s own code is ' + number(r.program.functions) + ' functions.'));
  }

  function renderMap(data) {
    var canvas = document.getElementById('map');
    var context = canvas.getContext('2d');
    var start = data.regions.program.start;
    var cells = Math.ceil((data.regions.program.end - start) / CELL);
    var filled = new Array(cells).fill(0);
    data.ranges.forEach(function (range) {
      var from = range[0] - start;
      var to = from + range[1];
      for (var at = from; at < to;) {
        var index = Math.floor(at / CELL);
        var next = Math.min(to, (index + 1) * CELL);
        if (index >= 0 && index < cells) { filled[index] += next - at; }
        at = next;
      }
    });
    var columns = 54;
    var rows = Math.ceil(cells / columns);
    var width = canvas.width / columns;
    var height = canvas.height / rows;
    var dark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    context.clearRect(0, 0, canvas.width, canvas.height);
    for (var i = 0; i < cells; i += 1) {
      var share = Math.min(1, filled[i] / CELL);
      var x = (i % columns) * width;
      var y = Math.floor(i / columns) * height;
      context.fillStyle = dark ? '#2b2c28' : '#ebe8de';
      context.fillRect(x + 1, y + 1, width - 2, height - 2);
      if (filled[i] > 0) {
        // Even one matched function must be visible, so the least shade is not the background.
        var alpha = 0.35 + 0.65 * Math.sqrt(share);
        context.fillStyle = 'rgba(' + (dark ? '92,196,168' : '31,111,92') + ',' + alpha + ')';
        context.fillRect(x + 1, y + 1, width - 2, height - 2);
      }
    }
    var touched = filled.filter(function (value) { return value > 0; }).length;
    document.getElementById('map-caption').textContent = number(touched) + ' of ' + number(cells) +
      ' cells hold at least one matched function.';
  }

  function renderMeta(data) {
    var parts = [];
    if (data.commit) { parts.push('commit ' + data.commit); }
    if (data.generated) { parts.push('generated ' + data.generated); }
    document.getElementById('meta').textContent = parts.join(', ');
  }

  function show(message) {
    var node = document.getElementById('error');
    node.textContent = message;
    node.hidden = false;
  }

  fetch('progress.json')
    .then(function (response) {
      if (!response.ok) { throw new Error('progress.json returned ' + response.status); }
      return response.json();
    })
    .then(function (data) {
      renderSummary(data);
      renderParts(data);
      renderHelp(data);
      renderBands(data);
      renderHistory(data);
      renderFlags(data);
      renderRegions(data);
      renderMap(data);
      renderMeta(data);
      renderFiles(data);
    })
    .catch(function (error) { show('Could not load the progress data: ' + error.message); });
}());
