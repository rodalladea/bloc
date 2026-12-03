"use strict";
(() => {
  function enhanceRedirects(editor) {
    const source = editor.querySelector('textarea');
    const controls = editor.querySelector('[data-redirect-controls]');
    const rows = controls.querySelector('[data-redirect-rows]');
    const template = controls.querySelector('template');
    const add = controls.querySelector('[data-add-url]');
    const label = source.labels[0];

    function update() {
      const inputs = Array.from(rows.querySelectorAll('input'));
      const values = inputs.map(input => input.value.trim());
      const empty = values.every(value => !value);
      inputs.forEach((input, index) => {
        const number = index + 1;
        input.required = empty && index === 0;
        input.id = 'redirect-url-' + number;
        input.setAttribute('aria-label', 'Redirect URL ' + number);
        const remove = input.nextElementSibling;
        remove.setAttribute('aria-label', 'Remove redirect URL ' + number);
        remove.hidden = inputs.length === 1;
      });
      source.value = values.filter(Boolean).join('\n');
      label.htmlFor = inputs[0].id;
      add.disabled = inputs.length >= 32;
    }

    function append(value) {
      const row = template.content.firstElementChild.cloneNode(true);
      const input = row.querySelector('input');
      input.value = value;
      row.querySelector('button').addEventListener('click', () => {
        const neighbor = row.nextElementSibling || row.previousElementSibling;
        row.remove();
        update();
        neighbor.querySelector('input').focus();
      });
      rows.append(row);
      return input;
    }

    const values = source.value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
    (values.length ? values : ['']).forEach(append);
    add.addEventListener('click', () => {
      const next = append('');
      update();
      next.focus();
    });
    rows.addEventListener('input', update);
    source.form.addEventListener('submit', update);
    source.required = false;
    source.hidden = true;
    editor.querySelector('#redirect-format').hidden = true;
    controls.hidden = false;
    update();
    if (source.getAttribute('aria-invalid') === 'true') rows.querySelector('input').focus();
  }

  const editor = document.querySelector('[data-redirect-editor]');
  if (editor) enhanceRedirects(editor);
})();
