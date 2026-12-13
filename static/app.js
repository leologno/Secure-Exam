(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // Mobile navigation drawer
  const openBtn = $('[data-nav-open]');
  const setNav = (open) => {
    document.body.classList.toggle('nav-open', open);
    if (openBtn) openBtn.setAttribute('aria-expanded', String(open));
  };
  if (openBtn) openBtn.addEventListener('click', () => setNav(true));
  $$('[data-nav-close]').forEach(el => el.addEventListener('click', () => setNav(false)));
  document.addEventListener('keydown', e => { if (e.key === 'Escape') setNav(false); });
  window.matchMedia('(min-width: 901px)').addEventListener('change', () => setNav(false));

  // Flash dismiss
  $$('.flash-x').forEach(b => b.addEventListener('click', () => b.closest('.flash').remove()));

  // File picker + drag and drop
  const fileInput = $('#fileInput'), dz = $('#dropzone');
  const label = $('#fileName'), hint = $('#fileHint');
  const fmt = n => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
  if (fileInput) {
    fileInput.addEventListener('change', () => {
      const f = fileInput.files[0];
      if (label) label.textContent = f ? f.name : 'Choose a file or drag it here';
      if (hint && f) hint.textContent = fmt(f.size) + ' selected';
      if (dz) dz.classList.toggle('has-file', !!f);
    });
  }
  if (dz && fileInput) {
    ['dragenter', 'dragover'].forEach(e => dz.addEventListener(e, x => { x.preventDefault(); dz.classList.add('dragging'); }));
    ['dragleave', 'drop'].forEach(e => dz.addEventListener(e, x => { x.preventDefault(); dz.classList.remove('dragging'); }));
    dz.addEventListener('drop', e => {
      if (e.dataTransfer.files.length) { fileInput.files = e.dataTransfer.files; fileInput.dispatchEvent(new Event('change')); }
    });
  }

  // Copy buttons for cryptographic values
  $$('[data-copy]').forEach(btn => btn.addEventListener('click', async () => {
    const target = document.getElementById(btn.dataset.copy);
    if (!target) return;
    try { await navigator.clipboard.writeText(target.textContent.trim()); } catch (_) { return; }
    const old = btn.textContent; btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = old; }, 1400);
  }));

  // Busy state on primary submit buttons (deferred so the form data is already captured)
  $$('form').forEach(form => form.addEventListener('submit', () => {
    const b = form.querySelector('button[type=submit]');
    if (!b) return;
    setTimeout(() => { b.classList.add('busy'); b.disabled = true; b.dataset.label = b.innerHTML; b.textContent = 'Working…'; }, 0);
  }));
  // Restore if the page is shown again from the back/forward cache
  window.addEventListener('pageshow', e => {
    if (!e.persisted) return;
    $$('button.busy').forEach(b => { b.classList.remove('busy'); b.disabled = false; if (b.dataset.label) b.innerHTML = b.dataset.label; });
  });
})();
