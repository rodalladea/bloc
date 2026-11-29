"use strict";
(() => {
  let sequence = 0;
  function enhanceSelect(select) {
    const id = 'ui-options-' + ++sequence;
    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.className = 'ui-select-trigger';
    trigger.id = select.id || id + '-trigger';
    trigger.setAttribute('role', 'combobox');
    trigger.setAttribute('aria-controls', id);
    trigger.setAttribute('aria-expanded', 'false');
    for (const attribute of ['aria-label', 'aria-labelledby', 'aria-describedby']) {
      if (select.hasAttribute(attribute)) trigger.setAttribute(attribute, select.getAttribute(attribute));
    }
    const list = document.createElement('div');
    list.className = 'ui-popup ui-select-options';
    list.id = id;
    list.popover = 'auto';
    trigger.style.anchorName = '--' + id;
    list.style.positionAnchor = '--' + id;
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', select.getAttribute('aria-label') || select.labels[0]?.textContent.trim() || select.name);
    trigger.setAttribute('popovertarget', id);
    const choices = Array.from(select.options, (option, index) => {
      const item = document.createElement('div');
      item.id = id + '-' + index;
      item.setAttribute('role', 'option');
      item.textContent = option.label;
      if (option.disabled) item.setAttribute('aria-disabled', 'true');
      list.append(item);
      return item;
    });
    let active = -1;
    const highlight = index => {
      if (!choices[index]) return;
      choices[active]?.removeAttribute('data-active');
      active = index;
      choices[index].setAttribute('data-active', '');
      trigger.setAttribute('aria-activedescendant', choices[index].id);
      choices[index].scrollIntoView({block: 'nearest'});
    };
    const sync = () => {
      trigger.textContent = select.selectedOptions[0]?.label || '';
      choices.forEach((item, index) => item.setAttribute('aria-selected', String(index === select.selectedIndex)));
    };
    const commit = index => {
      if (index >= 0 && !select.options[index].disabled && index !== select.selectedIndex) {
        select.selectedIndex = index;
        select.dispatchEvent(new Event('input', {bubbles: true}));
        select.dispatchEvent(new Event('change', {bubbles: true}));
      }
      list.hidePopover();
    };
    list.addEventListener('beforetoggle', event => {
      const open = event.newState === 'open';
      trigger.setAttribute('aria-expanded', String(open));
      if (open) {
        trigger.focus({preventScroll: true});
        sync();
        highlight(select.selectedIndex);
      } else {
        trigger.removeAttribute('aria-activedescendant');
      }
    });
    list.addEventListener('toggle', () => {
      if (list.matches(':popover-open')) choices[active]?.scrollIntoView({block: 'nearest'});
    });
    list.addEventListener('click', event => {
      const index = choices.indexOf(event.target.closest('[role="option"]'));
      if (index >= 0 && !select.options[index].disabled) {
        commit(index);
        trigger.focus();
      }
    });
    let typed = '';
    let lastKey = 0;
    trigger.addEventListener('keydown', event => {
      const open = list.matches(':popover-open');
      if (open && ['Enter', ' ', 'Tab'].includes(event.key)) {
        if (event.key !== 'Tab') event.preventDefault();
        commit(active);
        return;
      }
      const enabled = choices.map((_, i) => i).filter(i => !select.options[i].disabled);
      if (!enabled.length || event.ctrlKey || event.metaKey) return;
      const direction = ['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key);
      const printable = event.key.length === 1 && event.key !== ' ' && !event.altKey;
      if (!direction && !printable) return;
      event.preventDefault();
      if (!open) trigger.click();
      if (printable) {
        const key = event.key.toLocaleLowerCase();
        const now = performance.now();
        typed = now - lastKey < 700 && typed !== key ? typed + key : key;
        lastKey = now;
        const start = enabled.indexOf(active) + (typed.length === 1 ? 1 : 0);
        const ordered = [...enabled.slice(start), ...enabled.slice(0, start)];
        highlight(ordered.find(i => select.options[i].label.toLocaleLowerCase().startsWith(typed)));
      } else if (event.key === 'Home') highlight(enabled[0]);
      else if (event.key === 'End') highlight(enabled.at(-1));
      else if (open) {
        const step = event.key === 'ArrowDown' ? 1 : -1;
        highlight(enabled[Math.min(enabled.length - 1, Math.max(0, enabled.indexOf(active) + step))]);
      }
    });
    select.removeAttribute('id');
    select.hidden = true;
    trigger.disabled = select.disabled;
    select.after(trigger, list);
    select.addEventListener('change', sync);
    select.form?.addEventListener('reset', () => queueMicrotask(sync));
    sync();
  }

  const enhance = () => {
    if (!('showPopover' in HTMLElement.prototype)) return;
    document.querySelectorAll('.ui select[data-ui-select]:not([hidden], [multiple], [size])').forEach(enhanceSelect);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', enhance, {once: true});
  else enhance();
  document.addEventListener('htmx:afterSwap', enhance);
})();

(() => {
  const pendingHeadings = new WeakMap();
  document.addEventListener("ui:pending", event => {
    const form = event.target.closest?.("[data-ui-pending-heading]");
    const heading = form?.closest("main")?.querySelector("h1");
    if (!heading) return;
    if (event.detail?.active) {
      if (!pendingHeadings.has(form)) pendingHeadings.set(form, { text: heading.textContent, title: document.title });
      heading.textContent = form.dataset.uiPendingHeading;
      document.title = "bloc — " + heading.textContent;
    } else {
      const previous = pendingHeadings.get(form);
      if (previous) { heading.textContent = previous.text; document.title = previous.title; pendingHeadings.delete(form); }
    }
  });
  // The input owns the value, selection and clipboard. Slots only indicate focus.
  const markCodePosition = event => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || !input.matches(".ui .ui-otp > input")) return;
    const slots = input.previousElementSibling.children;
    const position = Math.min(input.selectionStart, slots.length - 1);
    Array.from(slots).forEach((slot, index) => slot.toggleAttribute("data-current", index === position));
  };
  for (const event of ["focusin", "input", "selectionchange"]) {
    document.addEventListener(event, markCodePosition);
  }

  const key = "bloc-ui.appearance";
  const root = document.documentElement;
  const valid = value => ["system", "light", "dark"].includes(value);
  const apply = value => {
    root.dataset.uiTheme = valid(value) ? value : "system";
    document.querySelectorAll("[data-ui-theme-control]").forEach(control => {
      control.value = root.dataset.uiTheme;
    });
    document.querySelectorAll("[data-ui-theme-choice]").forEach(button => {
      button.setAttribute("aria-pressed", String(button.dataset.uiThemeChoice === root.dataset.uiTheme));
    });
  };
  let saved;
  try { saved = localStorage.getItem(key); } catch { /* Storage is optional. */ }
  apply(root.hasAttribute("data-ui-theme-fixed") ? "system" : saved);
  const reveal = () => document.querySelectorAll("[data-ui-theme-picker]").forEach(picker => {
    picker.hidden = false;
    apply(root.dataset.uiTheme);
  });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", reveal, { once: true });
  else reveal();
  document.addEventListener("change", event => {
    if (!(event.target instanceof Element) || !event.target.matches("[data-ui-theme-control]") || !event.target.closest(".ui") || !valid(event.target.value)) return;
    apply(event.target.value);
    try { localStorage.setItem(key, root.dataset.uiTheme); } catch { /* Keep the current choice without persistence. */ }
  });
  document.addEventListener("click", event => {
    if (!(event.target instanceof Element)) return;
    const button = event.target.closest(".ui [data-ui-theme-choice]");
    if (button && valid(button.dataset.uiThemeChoice)) {
      apply(button.dataset.uiThemeChoice);
      try { localStorage.setItem(key, root.dataset.uiTheme); } catch { /* Storage is optional. */ }
      const dropdown = button.closest("[data-ui-dropdown]");
      if (dropdown) { dropdown.open = false; dropdown.querySelector("summary").focus(); }
    }
    document.querySelectorAll(".ui [data-ui-dropdown][open]").forEach(menu => {
      if (!menu.contains(event.target)) menu.open = false;
    });
  });
  document.addEventListener("keydown", event => {
    if (event.key !== "Escape") return;
    document.querySelectorAll(".ui [data-ui-dropdown][open]").forEach(menu => {
      event.preventDefault();
      menu.open = false;
      menu.querySelector("summary").focus();
    });
  });
  window.addEventListener("storage", event => {
    if (!root.hasAttribute("data-ui-theme-fixed") && (event.key === key || event.key === null)) apply(event.newValue);
  });
})();

(() => {
  document.addEventListener("click", async event => {
    const button = event.target.closest?.("[data-ui-copy-codes], [data-ui-download-codes]");
    const handoff = button?.closest(".ui .ui-recovery-handoff");
    if (!handoff || button.disabled) return;
    const codes = handoff.querySelector("textarea[readonly]");
    const feedback = handoff.querySelector('[role="status"]');
    if (!codes || !feedback) return;
    try {
      if (button.hasAttribute("data-ui-copy-codes")) {
        await navigator.clipboard.writeText(codes.value);
        feedback.textContent = "Recovery codes copied.";
      } else {
        const url = URL.createObjectURL(new Blob([codes.value + "\n"], {type: "text/plain;charset=utf-8"}));
        const link = document.createElement("a");
        link.href = url;
        link.download = "bloc-recovery-codes.txt";
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        feedback.textContent = "Recovery code download started. Check that you saved the file.";
      }
    } catch {
      feedback.textContent = "Select and save the codes manually, then confirm that you saved them.";
      codes.focus();
      codes.select();
    }
  });
})();

(() => {
  const enhance = () => {
    document.querySelectorAll('.ui .ui-recovery-actions[hidden]').forEach(actions => { actions.hidden = false; });
    for (const form of document.querySelectorAll('.ui [data-ui-password-visibility] form')) {
      if (form.querySelector('.password-visibility')) continue;
      const passwords = form.querySelectorAll('input[type="password"]:is([autocomplete="current-password"], [autocomplete="new-password"])');
      const last = passwords[passwords.length - 1]?.closest('.ui-field');
      if (!last) continue;
      const toggle = document.createElement('input');
      toggle.type = 'checkbox';
      const label = document.createElement('label');
      label.className = 'ui-check password-visibility';
      label.append(toggle, passwords.length === 1 ? 'Show password' : 'Show passwords');
      last.after(label);
      const setVisible = visible => {
        toggle.checked = visible;
        for (const input of passwords) input.type = visible ? 'text' : 'password';
      };
      toggle.addEventListener('change', () => setVisible(toggle.checked));
      form.addEventListener('submit', () => setVisible(false), {capture: true});
    }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', enhance, {once: true});
  else enhance();
  document.addEventListener('htmx:afterSwap', enhance);
  window.addEventListener('pagehide', () => {
    document.querySelectorAll('.password-visibility input:checked').forEach(toggle => toggle.click());
  });
})();
