(() => {
  const dialog = document.querySelector('#edit');
  const form = dialog.querySelector('form');
  const rows = [...form.querySelectorAll('.criterion')];
  const add = document.querySelector('#add-condition');
  const field = name => form.elements.namedItem(name);
  const countries = JSON.parse(dialog.dataset.countries);
  const names = new Intl.DisplayNames(['ko'], {type: 'region'});
  const english = new Intl.DisplayNames(['en'], {type: 'region'});
  const region = code => [...code].map(c => String.fromCodePoint(127397 + c.charCodeAt(0))).join('') +
    ' ' + names.of(code) + ' · ' + code;
  const providers = JSON.parse(dialog.dataset.providers);
  const button = (label, click) => {
    const el = document.createElement('button');
    el.type = 'button';
    el.textContent = label;
    el.onclick = click;
    return el;
  };

  function update() {
    const kind = field('kind').value;
    const counting = ['rate','attack'].includes(kind);
    const active = rows.filter(row => !row.hidden);
    active.forEach((row,i) => { row.querySelector('legend').textContent = '조건 ' + (i + 1); });
    add.disabled = active.length === rows.length;
    form.querySelector('.frequency').hidden = !counting;
    field('logic').options[1].disabled = counting;
    if (counting) field('logic').value = 'AND';
    const action = field('action');
    for (const item of action.options) {
      item.disabled = (item.value === 'ban' && !counting) ||
        (item.value === 'block' && counting) ||
        (item.value === 'allow' && (counting || active.some(row =>
          ['body','query'].includes(row.querySelector('select').value))));
    }
    if (action.selectedOptions[0]?.disabled) action.value = 'log';
    form.querySelector('.duration').hidden = action.value !== 'ban';
    for (const row of rows) {
      for (const el of row.querySelectorAll('input,select')) el.disabled = row.hidden;
      if (row !== rows[0]) {
        for (const option of row.querySelector('select').options) {
          option.disabled = kind === 'attack' && !['country','network','asn'].includes(option.value);
        }
      }
    }
  }

  rows.forEach((row,n) => {
    const suffix = n || '';
    const kind = field('kind' + suffix), op = field('op' + suffix), value = field('value' + suffix);
    const picker = row.querySelector('.picker'), search = picker.querySelector('input');
    const choices = picker.querySelector('.choices'), picked = picker.querySelector('.picked');
    let timer, generation = 0;
    const codes = () => value.value.split(/[ ,]+/).filter(Boolean);
    function renderPicked() {
      const tags = codes().map(code => {
        const label = kind.value === 'country' && /^[A-Z]{2}$/.test(code)
          ? region(code) : providers[code] || 'AS' + code;
        return button(label + ' ×', () => {
          value.value = codes().filter(c => c !== code).join(' ');
          renderPicked();
          results();
        });
      });
      picked.replaceChildren(...tags);
    }
    async function results() {
      const current = ++generation;
      const text = search.value.trim().toLowerCase();
      let options = [];
      if (kind.value === 'country') {
        options = Object.entries(countries).map(([code,local]) => [code,region(code),local,english.of(code)]);
        options = options.filter(entry => entry.join(' ').toLowerCase().includes(text))
          .sort((a,b) => a[1].localeCompare(b[1],'ko'));
      } else if (kind.value === 'asn' && text) {
        try {
          const res = await fetch('/policies/asn?q=' + encodeURIComponent(text));
          if (!res.ok) throw Error();
          options = await res.json();
          if (current !== generation) return;
          for (const [code,label] of options) providers[code] = label;
        } catch {
          if (current === generation) choices.textContent = '검색 실패 · 로그인과 연결 상태를 확인하세요.';
          return;
        }
      }
      if (current !== generation) return;
      const selected = new Set(codes());
      choices.replaceChildren(...options.filter(([id]) => !selected.has(id)).map(([id,label]) =>
        button(label, () => {
          value.value = [...new Set([...codes(),id])].join(' ');
          search.value = '';
          renderPicked();
          results();
          search.focus();
        })));
      if (!choices.childElementCount && text) choices.textContent = '추가할 검색 결과가 없습니다.';
    }
    function refresh() {
      const k = kind.value;
      const comparison = ['agent','body','query'].includes(k);
      row.querySelector('.comparison').hidden = !comparison;
      row.querySelector('.literal').hidden = !(k === 'network' || (comparison && ['contains','exact'].includes(op.value)));
      value.placeholder = k === 'network' ? '192.0.2.1 또는 192.0.2.0/24' : '비교할 문자열';
      picker.hidden = !['country','asn'].includes(k);
      search.placeholder = k === 'country' ? '국가명 또는 코드 · 여러 개 선택' : '사업자명 또는 ASN · 여러 개 선택';
      if (!picker.hidden && !row.hidden) {
        renderPicked();
        results();
      }
      update();
    }
    kind.onchange = () => {
      generation++;
      value.value = search.value = '';
      op.value = 'contains';
      refresh();
    };
    op.onchange = refresh;
    search.oninput = () => {
      generation++;
      clearTimeout(timer);
      timer = setTimeout(results,150);
    };
    search.onkeydown = event => { if (event.key === 'Enter') event.preventDefault(); };
    if (n) row.querySelector('.remove').onclick = () => {
      row.hidden = true;
      kind.value = 'network';
      kind.onchange();
    };
    refresh();
  });
  add.onclick = () => {
    const next = rows.find(row => row.hidden);
    if (next) {
      next.hidden = false;
      update();
      next.querySelector('select').focus();
    }
  };
  field('action').onchange = update;
  document.querySelector('#new-policy').onclick = () => dialog.showModal();
  document.querySelector('#close-editor').onclick = () => dialog.close();
  dialog.onclose = () => {
    if (dialog.dataset.open === '1') location.replace('/policies');
    else {
      form.reset();
      rows.forEach((row,i) => { row.hidden = i > 0; row.querySelector('select').onchange(); });
    }
  };
  if (dialog.dataset.open === '1') dialog.showModal();
})();
