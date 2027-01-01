'use strict';

// Draws the progress page from progress.json. A report too large to publish as one file keeps its function rows in
// further files beside it, fetched when a source file is opened or searched; the page makes no other request. It builds
// every element with textContent, so nothing in the data can become markup. Every section of the page is always drawn: one without data keeps its
// heading and shows "N/A: " and the reason, so nothing is left out.
(function () {
  var CELL = 4096;
  // The sections in the order of the page. Each has section#NAME-section, p#NAME-na for the N/A line and div#NAME-data
  // for what it shows; the summary is only section#summary, which always has figures.
  var SECTIONS = ['summary', 'states', 'programs', 'parts', 'help', 'files', 'bands', 'history', 'map', 'flags', 'documents'];

  function el(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    if (className) { node.className = className; }
    return node;
  }

  function number(n) { return Number(n).toLocaleString('en-GB'); }
  function percent(x) { return Number(x).toFixed(2) + '%'; }
  function missing(value) { return value === undefined || value === null || value === ''; }
  // What a figure or cell shows when its data is missing: "N/A: " and one line saying why.
  function notAvailable(reason) { return 'N/A: ' + reason; }

  // Marks a section as having no data: its line says why, and its (empty) data element is hidden.
  function unavailable(name, reason) {
    var note = document.getElementById(name + '-na');
    note.textContent = notAvailable(reason);
    note.hidden = false;
    document.getElementById(name + '-data').hidden = true;
  }

  // Marks a section as having some data and a gap: the data stays, and its line says what is missing.
  function partlyAvailable(name, reason) {
    var note = document.getElementById(name + '-na');
    note.textContent = notAvailable(reason);
    note.hidden = false;
  }

  function tile(value, label) {
    var box = el('div', null, 'tile');
    box.appendChild(el('div', value, 'value'));
    box.appendChild(el('div', label, 'label'));
    return box;
  }

  // The figures at the top, as [value, label] pairs. With a modules file (.reddington/modules.toml) the program's own
  // code leads, and the other makers' programs follow apart; without them, the one program's code.
  function headline(data) {
    var t = data.totals || (data.version && data.version.totals);
    if (t) {
      return [[percent(t.matched_pct_bytes), 'of ' + (data.version ? 'this version\'s' : 'all versions\'') +
          ' code matched, by bytes'],
        [number(t.matched) + ' of ' + number(t.functions), 'functions matched'],
        [number(t.matched_bytes) + ' of ' + number(t.bytes), 'bytes matched']];
    }
    var p = data.programs;
    if (!p) {
      var o = data.overall;
      return [[percent(o.matched_pct_bytes), 'of the program\'s code matched, by bytes'],
        [number(o.matched) + ' of ' + number(o.program_functions),
          'functions matched (' + percent(o.matched_pct_functions) + ')'],
        [number(o.matched_bytes) + ' of ' + number(o.program_bytes), 'bytes matched']];
    }
    var g = p.game;
    var bound = g.complete ? '' : 'at most ';
    var out = [[percent(g.matched_pct_bytes), 'of the program\'s own code matched, by bytes' + (g.complete ? '' :
        ', an upper bound: ' + g.missing.join(', ') + (g.missing.length === 1 ? ' still counts whole, its libraries' :
        ' still count whole, their libraries') + ' not yet separated')],
      [number(g.matched), 'functions matched in ' + plural(g.programs.length, 'program') + ' of the product'],
      [number(g.matched_bytes) + ' of ' + bound + number(g.at_most_bytes), 'bytes of the program\'s own code matched']];
    var others = p.with_optional.programs.filter(function (f) { return g.programs.indexOf(f) < 0; });
    if (others.length) {
      out.push([percent(p.with_optional.matched_pct_bytes), 'with the other makers\' programs (' + others.join(', ') +
        '), which are counted apart from the program']);
    } else {
      out.push(['N/A', 'with the other makers\' programs: the product has none, so there is nothing to count apart from it']);
    }
    return out;
  }

  var KINDS = {'binary': 'the program\'s', 'game': 'the program\'s', 'third-party': 'another maker\'s', 'launcher': 'another maker\'s launcher',
    'system': 'part of Windows', 'unknown': 'not known'};

  // One table row per program, as text cells: program, kind, maker, code, matched, own code, built in. A cell whose
  // data is missing says N/A and why.
  function programRows(data) {
    return data.programs.rows.map(function (r) {
      var kind = missing(r.kind) ? notAvailable('the module file gives no kind') :
        (KINDS[r.kind] || r.kind) + (r.confirmed ? '' : ' (proposed)');
      var open = r.open ? ', ' + number(r.open) + ' open' : '';
      var when = r.gate ? (r.gate.run.split(', ')[1] || r.gate.run) : '';
      var gate = r.gate ? '; the gate confirms ' + number(r.gate.confirmed) + ' (' + when + ')' : '';
      var matched = !r.counted ? 'not counted' :
        plural(r.matched, 'function') + ', ' + number(r.matched_bytes) + ' bytes' + open + gate;
      var share = percent(r.own_bytes ? 100 * r.matched_bytes / r.own_bytes : 0);
      var own = !r.counted ? notAvailable('not counted, so its own code is not measured') :
        r.own_bytes === null || r.own_bytes === undefined ?
          notAvailable('its libraries are not separated yet, so its own code is not known') :
        number(r.own_bytes) + ' bytes (' + share + ' matched)' +
        (r.own_from === 'library ranges' ? ', the code less the libraries a person marked' : '');
      var inside = r.library_bytes ? number(r.library_bytes) + ' bytes of libraries' : '';
      if (r.notices && r.notices.length) { inside += (inside ? '; ' : '') + 'notices of ' + r.notices.join(', '); }
      if (!inside) { inside = notAvailable('no library or notice is recorded for it'); }
      return [r.file, kind, r.maker || notAvailable('the module file states no maker'),
        missing(r.code_bytes) ? notAvailable('the module file gives no code size') : number(r.code_bytes), matched, own,
        inside];
    });
  }

  // The code segments of a 16-bit program, as text cells: segment, bytes, matched.
  function segmentRows(row) {
    return (row.segments || []).map(function (s) {
      var own = s.bytes - (s.library_bytes || 0);
      return ['segment ' + s.number + (s.name ? ' (' + s.name + ')' : ''), number(s.bytes),
        plural(s.matched, 'function') + ', ' + number(s.matched_bytes) + ' bytes (' +
        percent(own ? 100 * s.matched_bytes / own : 0) + (s.library_bytes ? ' of its ' + number(own) + ' own bytes; ' +
        number(s.library_bytes) + ' are libraries)' : ')')];
    });
  }

  var STATE_COLUMNS = ['functions', 'matched', 'partial', 'open_unscored', 'stub', 'asm_signed', 'asm_stated',
    'not_attempted', 'types_unknown'];

  // The kinds of wrong a partial function's counts are of, in the report's order, and the points of one of each. The
  // total ranks nothing.
  var LANES = [['order', 100], ['size', 20], ['slots', 10], ['regs_local', 5], ['regs_eval', 3], ['bytes', 1],
    ['references', 1], ['data', 1], ['body', 1], ['masked', 1], ['no_ret', 1], ['bases', 1]];

  // One row for each program whose functions' states the report holds, as text cells: the name, then each count. A count
  // nobody can know, for a program with no list of function starts, says so.
  function stateRows(data) {
    var rows = [];
    function add(name, s) {
      if (!s) { return; }
      rows.push([name].concat(STATE_COLUMNS.map(function (key) { return missing(s[key]) ? 'N/A' : number(s[key]); })));
    }
    // A page over several programs: a row for each, then their sum.
    if (data.units) {
      data.units.forEach(function (u) { add(u.label, u.states); });
      add('All of them', data.states);
      return rows;
    }
    add('The program\'s own code', data.states);
    ((data.programs && data.programs.rows) || []).forEach(function (r) {
      if (r.counted && r.file !== data.programs.tables_program) { add(r.file, r.states); }
    });
    return rows;
  }

  function renderStates(data) {
    var rows = stateRows(data);
    if (!rows.length) {
      unavailable('states', 'this report was written without them; reddington tools progress writes them');
      return;
    }
    var body = document.querySelector('#states tbody');
    rows.forEach(function (values) {
      var row = el('tr');
      values.forEach(function (v, i) { row.appendChild(el('td', v, i ? 'num' : null)); });
      body.appendChild(row);
    });
  }

  // What is wrong with a partial function: the points of each lane that has any, and the parts of the order lane.
  function laneText(counts, parts) {
    var found = [];
    (counts || []).forEach(function (n, i) {
      if (!n) { return; }
      var text = LANES[i][0] + ' ' + number(n * LANES[i][1]);
      if (i === 0 && parts) {
        text += ' [' + number(parts[0]) + ' inserted, ' + number(parts[1]) + ' deleted, ' + number(parts[2]) + ' moved]';
      }
      found.push(text);
    });
    return found.length ? ' (' + found.join(', ') + ')' : '';
  }

  // What a function's row says of its state. A seventh element, [kind, score, types unknown, lanes, order parts], adds
  // to the state.
  function stateText(f) {
    var extra = f[6] || [0, 0, 0];
    var text = STATE[f[2]];
    if (extra[0] === 3) { text = 'partial, score ' + number(extra[1]) + laneText(extra[3], extra[4]); }
    if (extra[0] === 4) { text = 'stub'; }
    if (extra[0] === 5) { text = 'assembly'; }
    if (extra[0] === 6) { text = 'open, assembly with no sign'; }
    return extra[2] ? text + ', types unknown' : text;
  }

  function renderSummary(data) {
    var target = document.getElementById('summary');
    headline(data).forEach(function (t) { target.appendChild(tile(t[0], t[1])); });
  }

  function cells(row, values) {
    values.forEach(function (v, i) { row.appendChild(el('td', v, i === 3 ? 'num' : null)); });
    return row;
  }

  function renderPrograms(data) {
    if (!data.programs || !data.programs.rows.length) {
      unavailable('programs', 'this project has no .reddington/modules.toml listing the programs, so they are not listed');
      return;
    }
    var body = document.querySelector('#programs tbody');
    var rows = data.programs.rows;
    programRows(data).forEach(function (values, i) {
      body.appendChild(cells(el('tr'), values));
      segmentRows(rows[i]).forEach(function (seg) {
        // A segment is a part of its program: its name spans the first three columns, its figure the last three.
        var row = el('tr', null, 'segment');
        var name = row.appendChild(el('td', seg[0]));
        name.colSpan = 3;
        row.appendChild(el('td', seg[1], 'num'));
        var matched = row.appendChild(el('td', seg[2]));
        matched.colSpan = 3;
        body.appendChild(row);
      });
    });
    var p = data.programs;
    document.getElementById('programs-note').textContent = 'The main program is ' + (p.target || 'not named') +
      ' and the programs it uses. ' +
      'Another maker\'s program is counted on its own and never in the program\'s total. A kind marked proposed comes ' +
      'from fixed rules over what each file says about itself; the others a person confirmed.';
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
  function repository(path) { return document.getElementById('repo').href + '/blob/main/' + path; }

  function link(text, path) {
    var node = el('a', text);
    node.href = repository(path);
    return node;
  }

  // The label the project records for its compiler's run-time library.
  function runtimeLabel(data) {
    return (data.site && data.site.runtime_label) || 'run-time library';
  }

  // The parts need the tables of the repository. A report without them says so, and says what the function starts alone
  // tell of the run-time library and the import thunks.
  function renderParts(data) {
    if (!data.parts) {
      var r = data.regions;
      var apart = r.library.functions + r.thunks.functions > 0;
      unavailable('parts', 'this project has no tables/functions.csv, so the program is not divided into its own code, ' +
        'a framework, the run-time library and the import thunks. ' + (apart ? 'By the function starts alone, the ' +
        runtimeLabel(data) + ' holds ' + plural(r.library.functions, 'function') + ' and the import thunks ' +
        plural(r.thunks.functions, 'function') + ', which are left out of the totals above.' :
        'The ' + runtimeLabel(data) + ' and the import thunks are not separated from the program\'s own code yet, so ' +
        'every function counts as the program\'s own.'));
      return;
    }
    var part = {};
    data.parts.forEach(function (p) { part[p.key] = p; });
    partsTable(data);
    var own = part.program;
    var passed = own.passed === null ? '' : ' Of these, ' + number(own.passed) + ' functions and ' + number(own.passed_bytes) +
      ' bytes also pass tools/check.py; the others use a class name that is not the one in the program.';
    var linked = data.parts.filter(function (p) { return p.key !== 'program' && p.key !== 'imports' && p.bytes > 0; })
      .map(function (p) { return p.label + ' (' + number(p.bytes) + ' bytes)'; });
    var name = data.programs && data.programs.tables_program ? data.programs.tables_program : 'the program';
    if (data.programs && data.programs.tables_program) {
      document.querySelector('#parts-section h2').textContent = 'What ' + name + ' consists of';
    }
    document.getElementById('counting').textContent = 'The main line counts the code of ' + name + ' from its first ' +
      'function to the end of its code, ' + number(data.overall.program_bytes) + ' bytes, with the libraries named ' +
      'below left out wherever the linker put them' + (linked.length ? ': ' + linked.join(', ') : '') + '. It still ' +
      'holds the data between functions. Its own code alone is ' + number(own.bytes) + ' bytes: ' +
      number(own.matched) + ' functions and ' + number(own.matched_bytes) + ' bytes of it are matched, ' +
      percent(own.bytes ? 100 * own.matched_bytes / own.bytes : 0) + ', the files with several functions included.' +
      passed;
  }

  function partsTable(data) {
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
  }

  function fileName(file) { return file.name || 'Not assigned to a file'; }

  var STATE = ['open', 'in progress', 'matched'];
  var wanted = '';

  function isHit(f) {
    return wanted !== '' && (hex(f[0]).indexOf(wanted) >= 0 || (f[3] + ' ' + (f[4] || '')).toLowerCase().indexOf(wanted) >= 0);
  }

  // The files of function rows of a report that was split, by name, and the source file whose dialog is shown.
  var rowFiles = {};
  var shown = null;

  // The rows of one further file. A fetch that failed is forgotten, so that the next try asks again.
  function rowFile(data, index) {
    var name = data.function_files[index];
    if (!rowFiles[name]) {
      rowFiles[name] = fetch(name + '?v=' + encodeURIComponent(data.commit || '')).then(function (response) {
        if (!response.ok) { throw new Error(name + ' returned ' + response.status); }
        return response.json();
      }).catch(function (error) {
        delete rowFiles[name];
        throw error;
      });
    }
    return rowFiles[name];
  }

  // Puts a source file's rows on it, from as many further files as they run over: rows is [first file, place of the
  // first row there, count].
  function loadRows(data, file) {
    if (file.functions) { return Promise.resolve(); }
    var found = [];
    var count = file.rows[2];
    function from(index, offset) {
      if (found.length >= count) {
        file.functions = found;
        return Promise.resolve();
      }
      return rowFile(data, index).then(function (rows) {
        var part = rows.slice(offset, offset + count - found.length);
        if (!part.length) { throw new Error(data.function_files[index] + ' does not hold the rows the report names'); }
        found = found.concat(part);
        return from(index + 1, 0);
      });
    }
    return from(file.rows[0], file.rows[1]);
  }

  function fillFile(file) {
    var body = document.querySelector('#file-functions tbody');
    body.textContent = '';
    file.functions.forEach(function (f) {
      var row = el('tr', null, isHit(f) ? 'hit' : '');
      row.appendChild(el('td')).appendChild(el('code', hex(f[0])));
      row.appendChild(el('td', number(f[1]), 'num'));
      var state = row.appendChild(el('td'));
      state.appendChild(f[5] ? link(stateText(f), f[5]) : el('span', stateText(f)));
      var name = row.appendChild(el('td'));
      name.appendChild(el('code', f[3]));
      if (f[4] && f[3].indexOf(f[4] + '::') !== 0) { name.appendChild(el('span', 'class ' + f[4], 'note')); }
      body.appendChild(row);
    });
  }

  function openFile(data, file) {
    var dialog = document.getElementById('file');
    var note = document.getElementById('file-note');
    var figures = number(file.matched) + ' of ' + plural(file.count, 'function') + ' and ' + number(file.matched_bytes) +
      ' of ' + number(file.bytes) + ' bytes matched. Starts at ' + hex(file.start) + '.';
    shown = file;
    document.getElementById('file-name').textContent = fileName(file);
    if (file.functions) {
      note.textContent = figures;
      fillFile(file);
    } else {
      note.textContent = figures + ' Loading the functions.';
      document.querySelector('#file-functions tbody').textContent = '';
      loadRows(data, file).then(function () {
        if (shown !== file) { return; }
        note.textContent = figures;
        fillFile(file);
      }).catch(function (error) {
        if (shown === file) { note.textContent = figures + ' Could not load the functions: ' + error.message; }
      });
    }
    dialog.showModal();
    dialog.scrollTop = 0;
    document.getElementById('file-name').focus();
    window.history.replaceState(null, '', '#file=' + encodeURIComponent(file.name));
  }

  function renderFiles(data) {
    if (!data.modules || !data.modules.length) {
      unavailable('files', 'this project has no tables/functions.csv, so there is no list of source files');
      return;
    }
    if (!data.modules.some(function (m) { return m.name; })) {
      partlyAvailable('files', 'this project has no source-unit table yet (tables/modules.csv), so its functions are ' +
        'grouped by part only and no source file has a name');
    }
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
        block.addEventListener('click', function () { openFile(data, file); });
        box.appendChild(block);
        blocks.push({ node: block, file: file, group: group });
      });
      groups.push({ node: group, open: group.open });
      target.appendChild(group);
    });

    var find = document.getElementById('find');
    var loading = false;
    // Fetches every row the search has not got, all at once; until they are here, only file names are searched.
    function loadAll() {
      if (loading) { return; }
      loading = true;
      Promise.all(data.modules.map(function (m) { return loadRows(data, m); })).then(function () {
        loading = false;
        search();
      }).catch(function (error) {
        loading = false;
        if (wanted !== '') {
          document.getElementById('found').textContent = 'Only file names are searched: could not load the functions, ' +
            error.message;
        }
      });
    }

    function search() {
      var missingRows = data.modules.some(function (m) { return !m.functions; });
      var functions = 0;
      var files = 0;
      groups.forEach(function (g) { g.node.open = g.open; });
      blocks.forEach(function (b) {
        var hits = (b.file.functions || []).filter(isHit).length;
        var show = wanted === '' || hits > 0 || b.file.name.toLowerCase().indexOf(wanted) >= 0;
        b.node.hidden = !show;
        if (wanted !== '' && show) { files += 1; functions += hits; b.group.open = true; }
      });
      document.getElementById('found').textContent = wanted === '' ? '' :
        missingRows ? plural(files, 'file') + ' found by name. Loading the functions to search them.' :
        plural(files, 'file') + ' with ' + plural(functions, 'function') + ' found. Open a file to see them marked.';
      return wanted !== '' && missingRows;
    }

    find.addEventListener('input', function () {
      wanted = find.value.trim().toLowerCase();
      if (search()) { loadAll(); }
    });

    var dialog = document.getElementById('file');
    document.getElementById('file-close').addEventListener('click', function () { dialog.close(); });
    dialog.addEventListener('click', function (event) { if (event.target === dialog) { dialog.close(); } });
    dialog.addEventListener('close', function () { window.history.replaceState(null, '', window.location.pathname + window.location.search); });

    var asked = /^#file=(.+)$/.exec(window.location.hash);
    var name = asked && decodeURIComponent(asked[1]);
    data.modules.filter(function (m) { return name && m.name === name; }).slice(0, 1).forEach(function (m) { openFile(data, m); });
  }

  // The source files to work on next, from the work queue or by the least code left.
  function renderHelp(data) {
    if (!data.modules || !data.modules.length) {
      unavailable('help', 'this project has no tables/functions.csv, so there is no source-unit table yet and no source ' +
        'files to queue');
      return;
    }
    if (!data.modules.some(function (m) { return m.name; })) {
      unavailable('help', 'this project has no source-unit table yet (tables/modules.csv), so there are no named source ' +
        'files to queue');
      return;
    }
    if (!data.help || !data.help.order.length) {
      unavailable('help', 'every named source file is matched, so none is left to queue');
      return;
    }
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
      button.addEventListener('click', function () { openFile(data, file); });
      item.appendChild(button);
      item.appendChild(el('span', plural(file.count - file.matched, 'function') + ' left, ' +
        number(file.bytes - file.matched_bytes) + ' bytes', 'note'));
      list.appendChild(item);
    });
  }

  function renderDocuments(data) {
    if (!data.documents || !data.documents.length) {
      unavailable('documents', 'this project has no .md file in docs/');
      return;
    }
    var line = document.getElementById('documents');
    line.appendChild(document.createTextNode('More to read: '));
    data.documents.forEach(function (d, i) {
      if (i) { line.appendChild(document.createTextNode(', ')); }
      line.appendChild(link(d[1], d[0]));
    });
  }

  // The line of a curve in the 1000 by 200 box of its drawing.
  function curve(points) {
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
    return d;
  }

  function renderHistory(data) {
    var points = data.history || [];
    if (points.length < 2) {
      unavailable('history', data.units ? 'the commits that changed the programs\' sources carry fewer than two ' +
        'different times, so there is no curve yet' : 'fewer than two commits have changed src/ so far, so there is no ' +
        'curve yet');
      return;
    }
    document.getElementById('history-line').setAttribute('d', curve(points));
    var last = points[points.length - 1];
    var sameDay = points[0][0].slice(0, 10) === last[0].slice(0, 10);
    function when(text) { return text.slice(0, 10) + (sameDay ? ' ' + text.slice(11, 16) : ''); }
    var target = document.getElementById('history');
    var ends = target.appendChild(el('div', null, 'ends note'));
    ends.appendChild(el('span', when(points[0][0]) + ': ' + number(points[0][2]) + ' bytes'));
    ends.appendChild(el('span', when(last[0]) + ': ' + number(last[2]) + ' bytes'));
    document.getElementById('history-note').textContent = 'The count at the top, from the commits of the repository: ' +
      plural(last[1], 'function') + ', ' + number(last[2]) + ' bytes at the last one.';
  }

  function renderBands(data) {
    if (!data.bands.some(function (band) { return band.total > 0; })) {
      unavailable('bands', 'the program has no function start yet, so there are no sizes to put in bands');
      return;
    }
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
    if (!data.flags.length) {
      unavailable('flags', 'no function is matched yet, so no switch set is recorded');
      return;
    }
    var list = document.getElementById('flags');
    data.flags.forEach(function (item) {
      var li = el('li');
      li.appendChild(el('code', item.flags));
      li.appendChild(document.createTextNode(': ' + number(item.count) + ' functions'));
      list.appendChild(li);
    });
  }

  function renderMap(data) {
    var region = data.regions.program;
    if (!data.ranges.length || !(region.end > region.start)) {
      unavailable('map', data.ranges.length ? 'the program has no function start, so there is no code to map' :
        'no function is matched yet, so the map has nothing to show');
      return;
    }
    drawMap(document.getElementById('map'), document.getElementById('map-caption'), data.ranges, region);
  }

  function drawMap(canvas, caption, ranges, region) {
    var start = region.start;
    var cells = Math.ceil((region.end - start) / CELL);
    var context = canvas.getContext('2d');
    var filled = new Array(cells).fill(0);
    ranges.forEach(function (range) {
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
    caption.textContent = number(touched) + ' of ' + number(cells) +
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

  // The rows of one version's table, as text cells: its programs, then those not started. A link names the program's page.
  function fileRows(block) {
    return block.files.map(function (f) {
      return { prefix: f.prefix, cells: [f.title + (f.shared ? ' (shared)' : ''), f.compiler,
        number(f.matched) + ' of ' + number(f.functions), number(f.matched_bytes) + ' of ' + number(f.bytes),
        percent(f.matched_pct_bytes)] };
    }).concat(block.not_started.map(function (p) {
      return { prefix: null, cells: [p.file, '', 'not started', '0 of ' + number(p.bytes), percent(0)] };
    }));
  }

  // One version's table. Only a repository with versions has it, so it is built here and not in the page's template.
  function versionSection(block, linked) {
    var section = el('section');
    var heading = section.appendChild(el('h2'));
    var address = '?version=' + encodeURIComponent(block.name);
    if (linked) {
      var own = el('a', block.title);
      own.href = address;
      heading.appendChild(own);
    } else {
      heading.textContent = 'Programs';
    }
    var t = block.totals;
    section.appendChild(el('p', number(t.matched) + ' of ' + number(t.functions) + ' functions and ' +
      number(t.matched_bytes) + ' of ' + number(t.bytes) + ' bytes matched (' + percent(t.matched_pct_bytes) + ').', 'note'));
    var table = section.appendChild(el('table'));
    var head = table.appendChild(el('thead')).appendChild(el('tr'));
    ['Program', 'Compiler', 'Functions matched', 'Bytes matched', 'Share'].forEach(function (name, n) {
      head.appendChild(el('th', name, n > 1 ? 'num' : null));
    });
    var body = table.appendChild(el('tbody'));
    fileRows(block).forEach(function (r) {
      var row = el('tr');
      var first = row.appendChild(el('td', r.prefix ? null : r.cells[0]));
      if (r.prefix) {
        var page = el('a', r.cells[0]);
        page.href = address + '&target=' + encodeURIComponent(r.prefix);
        first.appendChild(page);
      }
      r.cells.slice(1).forEach(function (v, n) { row.appendChild(el('td', v, n ? 'num' : null)); });
      body.appendChild(row);
    });
    return section;
  }

  // The page's subtitle names every compiler of the versions shown; the template knows only one.
  function subtitle(data, blocks) {
    var names = [];
    blocks.forEach(function (b) {
      b.files.forEach(function (f) { if (names.indexOf(f.compiler) < 0) { names.push(f.compiler); } });
    });
    var last = names.pop();
    var list = names.length ? names.join(', ') + ' and ' + last : last;
    var site = data.site || {};
    var about = [site.publisher, site.build].filter(Boolean).join(', ');
    return (about ? about + '. ' : '') + 'A work in progress: C and C++ that compiles to the original bytes with ' + list + '.';
  }

  // What the totals of the versions shown count, where that is not plain from the figures.
  function totalNotes(data, blocks) {
    var notes = [];
    if (data.shared) {
      notes.push('A program that several versions ship is counted once in the totals above, so the versions do not add ' +
        'up to them.');
    }
    if (blocks.some(function (b) { return b.not_started.length; })) {
      notes.push('Function totals leave out the programs not started; byte totals count them.');
    }
    return notes;
  }

  function backLink(heading, text, address) {
    var back = el('a', text);
    back.href = address;
    heading.parentNode.appendChild(el('p')).appendChild(back);
  }

  function unitPage(u) {
    return '?version=' + encodeURIComponent(u.version) + '&target=' + encodeURIComponent(u.prefix);
  }

  function unitLink(u, text) {
    var node = el('a', text);
    node.href = unitPage(u);
    return node;
  }

  // The parts of every program that has function tables, added together.
  function renderSumParts(data) {
    var none = data.parts_missing;
    if (!data.parts) {
      unavailable('parts', 'no program has a tables/functions.csv yet, so none is divided into its parts');
      return;
    }
    if (none.length) { partlyAvailable('parts', 'these have no tables/functions.csv and are left out: ' + none.join(', ')); }
    document.querySelector('#parts-section h2').textContent = 'What the programs consist of';
    document.getElementById('counting').textContent = 'The parts of the programs that have function tables, added together.';
    partsTable(data);
  }

  function renderSumHelp(data) {
    if (!data.help.length) {
      unavailable('help', 'no program has a named source file left to queue; that takes a source-unit table ' +
        '(tables/modules.csv) with files not yet matched');
      return;
    }
    document.getElementById('help-note').textContent = 'The next source files of the programs. Open a program to see ' +
      'a file\'s functions.';
    var list = document.getElementById('help');
    data.help.forEach(function (file) {
      var item = el('li');
      item.appendChild(unitLink(file, file.name + ' in ' + file.label));
      item.appendChild(el('span', plural(file.left, 'function') + ' left, ' + number(file.bytes_left) + ' bytes', 'note'));
      list.appendChild(item);
    });
  }

  // Source files cannot be added up, so each program has its bar and the way to its own files.
  function renderSumFiles(data) {
    var target = document.getElementById('files');
    document.querySelector('#files-section h2').textContent = 'Each program';
    document.getElementById('find-line').hidden = true;
    document.querySelector('#files-data p').textContent = 'The source files and functions of a program are on its own ' +
      'page.';
    data.units.forEach(function (u) {
      var box = target.appendChild(el('div', null, 'unit'));
      box.appendChild(unitLink(u, u.label));
      box.appendChild(el('span', number(u.matched_bytes) + ' of ' + number(u.bytes) + ' bytes matched' +
        (u.source_files ? ', ' + number(u.source_files_matched) + ' of ' + plural(u.source_files, 'named source file') +
          ' done' : ''), 'size'));
      box.appendChild(bar(u.bytes ? u.matched_bytes / u.bytes : 0));
    });
  }

  function renderSumHistory(data) {
    renderHistory(data);
    // Without a curve for the sum, the programs that have one still show it, and the empty box stays away.
    document.getElementById('history').hidden = data.history.length < 2;
    var target = document.getElementById('history-data');
    data.units.forEach(function (u) {
      if (u.history.length < 2) { return; }
      target.hidden = false;
      var box = target.appendChild(el('div', null, 'unit-curve'));
      box.appendChild(unitLink(u, u.label));
      var svg = box.appendChild(document.createElementNS('http://www.w3.org/2000/svg', 'svg'));
      svg.setAttribute('viewBox', '0 0 1000 200');
      svg.setAttribute('preserveAspectRatio', 'none');
      svg.setAttribute('aria-hidden', 'true');
      svg.appendChild(document.createElementNS('http://www.w3.org/2000/svg', 'path')).setAttribute('d', curve(u.history));
      box.appendChild(el('span', number(u.history[u.history.length - 1][2]) + ' bytes at the last commit', 'note'));
    });
  }

  // A map of one program's code says nothing of another's, so each has its own.
  function renderSumMaps(data) {
    var drawn = data.units.filter(function (u) { return u.ranges.length && u.region.end > u.region.start; });
    if (!drawn.length) {
      unavailable('map', 'no function is matched yet, so the maps have nothing to show');
      return;
    }
    document.getElementById('map').hidden = true;
    document.getElementById('map-caption').hidden = true;
    var target = document.getElementById('map-data');
    drawn.forEach(function (u) {
      var box = target.appendChild(el('div', null, 'unit-map'));
      box.appendChild(unitLink(u, u.label));
      var canvas = box.appendChild(el('canvas'));
      canvas.width = 960;
      canvas.height = 200;
      canvas.setAttribute('role', 'img');
      canvas.setAttribute('aria-label', 'Map of matched bytes across the code of ' + u.label);
      drawMap(canvas, box.appendChild(el('p', '', 'note')), u.ranges, u.region);
    });
  }

  // The landing view, or one version's view: the totals, the tables, and what a program's page shows, over them all.
  function renderVersions(data) {
    var blocks = data.versions || [data.version];
    document.querySelector('header .sub').textContent = subtitle(data, blocks);
    if (data.version) {
      var heading = document.querySelector('h1');
      heading.textContent += ': ' + data.version.title;
      backLink(heading, 'All versions', window.location.pathname);
    }
    renderSummary(data);
    var after = document.getElementById('summary');
    var parts = totalNotes(data, blocks).map(function (note) { return el('p', note, 'note'); })
      .concat(blocks.map(function (b) { return versionSection(b, !data.version); }));
    var next = after.nextSibling;
    parts.forEach(function (node) { after.parentNode.insertBefore(node, next); });
    if (data.version) { renderPrograms(data); }
    renderMeta(data);
    // The tables of the versions stand for the programs' table. A report written without the programs' sums has no more.
    SECTIONS.slice(1).forEach(function (name) {
      var shown = name === 'programs' ? !!data.version : !!data.units;
      if (!shown) { document.getElementById(name + '-section').hidden = true; }
    });
    if (!data.units) { return; }
    renderStates(data);
    renderSumParts(data);
    renderSumHelp(data);
    renderSumFiles(data);
    renderBands(data);
    renderSumHistory(data);
    renderSumMaps(data);
    renderFlags(data);
    renderDocuments(data);
  }

  // Draws every section of the page from a report.
  function render(data) {
    if (data.versions || data.version) { renderVersions(data); return; }
    renderSummary(data);
    renderStates(data);
    renderPrograms(data);
    renderParts(data);
    renderHelp(data);
    renderFiles(data);
    renderBands(data);
    renderHistory(data);
    renderMap(data);
    renderFlags(data);
    renderDocuments(data);
    renderMeta(data);
  }

  // One program's own page: its name, version and compiler at the head, the way back, and its further files beside its
  // report.
  function aboutTarget(data, folder) {
    data.function_files = (data.function_files || []).map(function (name) { return folder + name; });
    var heading = document.querySelector('h1');
    var about = data.target;
    heading.textContent += ': ' + about.title;
    document.querySelector('header .sub').textContent = 'Version ' + about.version + ', matched with ' + about.compiler + '.';
    backLink(heading, 'All programs of this version', '?version=' + encodeURIComponent(about.version));
  }

  var api = {aboutTarget: aboutTarget, headline: headline, fileRows: fileRows, stateRows: stateRows, stateText: stateText,
    programRows: programRows, segmentRows: segmentRows, render: render, SECTIONS: SECTIONS};
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; return; } // a test, not a browser

  // ?version=NAME opens one version's page and &target=PREFIX one program's: its report lies below targets/, with its
  // further files beside it.
  function asked(key) {
    var found = new RegExp('[?&]' + key + '=([A-Za-z0-9_-][A-Za-z0-9._-]*)').exec(window.location.search);
    return found ? found[1] : '';
  }
  var version = asked('version');
  var target = version && asked('target');
  var folder = version ? 'targets/' + version + '/' + (target ? target + '/' : '') : '';

  fetch(folder + 'progress.json')
    .then(function (response) {
      if (!response.ok) { throw new Error(folder + 'progress.json returned ' + response.status); }
      return response.json();
    })
    .then(function (data) {
      if (target) { aboutTarget(data, folder); }
      render(data);
      if (target) { document.getElementById('programs-section').hidden = true; }
    })
    .catch(function (error) { show('Could not load the progress data: ' + error.message); });
}());
