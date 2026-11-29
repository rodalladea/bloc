"use strict";
(() => {
  // Remove access-code fragments before any application script can submit a request.
  const fragment = new URLSearchParams(location.hash.slice(1));
  let code = fragment.get('code');
  const settingsSection = /^\/admin\/realms\/[^/]+\/authentication$/.test(location.pathname)
    && ['#registration', '#passwords', '#access-links', '#sessions', '#two-factor'].includes(location.hash);
  if (location.hash && !settingsSection) history.replaceState(null, '', location.pathname + location.search);
  const fill = () => { const field=document.querySelector('input[name="code"]'); if(field && code) field.value=code; code=null; };
  document.addEventListener('DOMContentLoaded',fill,{once:true});
  const revealCopy = () => document.querySelectorAll('[data-copy][hidden]').forEach(button => { button.hidden = false; });
  document.addEventListener('DOMContentLoaded', revealCopy, {once: true});
  document.addEventListener('htmx:afterSwap', revealCopy);
  const finish = () => {
    const main = document.querySelector('main');
    const button = main?.querySelector('button[data-original-label]');
    if (button) {
      button.textContent = button.dataset.originalLabel;
      delete button.dataset.originalLabel;
      button.removeAttribute('aria-busy');
      button.disabled = false;
    }
    main?.querySelectorAll('.working, #realm-loading').forEach(status => status.hidden = true);
    main?.removeAttribute('aria-busy');
  };
  document.addEventListener('htmx:beforeRequest', event => {
    const main = document.querySelector('main');
    if (!main) return;
    main.setAttribute('aria-busy', 'true');
    const form = event.detail.elt.closest('form');
    const status = main.querySelector(form ? '.working' : '#realm-loading');
    const button = form?.querySelector('button[type="submit"]');
    if (button) {
      button.dataset.originalLabel = button.textContent;
      button.textContent = button.dataset.pendingLabel || 'Working…';
      button.disabled = true;
      button.setAttribute('aria-busy', 'true');
      if (status) status.textContent = button.textContent;
    }
    if (status) status.hidden = false;
  });
  document.addEventListener('htmx:beforeSwap',e=>{if([400,403,404,409,413,415,422,429,503].includes(e.detail.xhr.status)){e.detail.shouldSwap=true;e.detail.isError=false;}});
  document.addEventListener('htmx:afterRequest',finish);
  document.addEventListener('htmx:afterSwap', () => {
    finish();
    const next = document.querySelector('#feedback') || document.querySelector('main [aria-invalid=true]')
      || document.querySelector('#confirmation') || document.querySelector('main h1');
    next?.focus();
  });
  document.addEventListener('htmx:afterSettle',()=>{document.querySelectorAll('nav[aria-label="My Account"] a').forEach(a=>{if(location.pathname===a.pathname || location.pathname.startsWith(a.pathname+'/'))a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');});});
  for(const event of ['htmx:sendError','htmx:timeout'])document.addEventListener(event,()=>{finish();const main=document.querySelector('main');if(!main)return;let alert=document.querySelector('#feedback');if(!alert){alert=document.createElement('div');alert.id='feedback';alert.className='notice ui-notice error ui-notice--error';alert.tabIndex=-1;alert.setAttribute('role','alert');main.querySelector('.heading')?.after(alert);}alert.replaceChildren(document.createTextNode('The response was lost. Your change may have been saved. Reload and review before trying again. '));const a=document.createElement('a');a.href=location.pathname;a.textContent='Reload';alert.append(a);alert.focus();});
  document.addEventListener('click',async e=>{const button=e.target.closest('[data-copy]');if(!button)return;const field=document.getElementById(button.dataset.copy);if(!field)return;try{await navigator.clipboard.writeText(field.value);button.textContent='Copied';}catch{field.select();button.textContent='Select and copy';}});
})();
