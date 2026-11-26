/* ==========================================================================
   OWNER SETTINGS : Telegram owner-only access control. The server remains the
   authority; this screen only renders the signed server response and submits
   owner actions.
   ========================================================================== */
const OWNER_UI = { edit: false, busy: false, err: '' };

function accessState() {
  return ACCT.access || { owner: false, allowed: true, approveAll: true, approvedIds: [] };
}
function accessAllowsGame() {
  return ACCT.state !== 'ready' || !ACCT.user || !ACCT.access || ACCT.access.allowed !== false;
}
function ownerSync() {
  const a = accessState(), btn = $('ownerBtn'), lock = $('accessLock');
  if (btn) btn.classList.toggle('hidden', !a.owner);
  if (lock) lock.classList.toggle('hidden', accessAllowsGame());
}
function ownerSetAccess(access) {
  if (access) ACCT.access = access;
  ownerSync();
}
async function ownerLoad() {
  if (OWNER_UI.busy || !accessState().owner) return;
  OWNER_UI.busy = true; OWNER_UI.err = ''; ownerRender();
  const r = await acctApi('owner-access');
  OWNER_UI.busy = false;
  if (r.ok && r.data && r.data.access) ownerSetAccess(r.data.access);
  else OWNER_UI.err = (r.data && r.data.error) || _t('Owner settings could not be loaded.');
  ownerRender();
}
async function ownerToggleAll() {
  if (OWNER_UI.busy || !accessState().owner) return;
  OWNER_UI.busy = true; OWNER_UI.err = ''; ownerRender();
  const r = await acctApi('owner-access', { action: 'toggle-all' });
  OWNER_UI.busy = false;
  if (r.ok && r.data && r.data.access) { OWNER_UI.edit = false; ownerSetAccess(r.data.access); }
  else OWNER_UI.err = (r.data && r.data.error) || _t('Owner settings could not be saved.');
  ownerRender();
}
async function ownerSaveIds() {
  if (OWNER_UI.busy || !accessState().owner || accessState().approveAll) return;
  const raw = String(($('ownerIdsInput') || {}).value || ''), ids = raw.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  if (ids.length > 20 || ids.some((x) => !/^\d+$/.test(x))) { OWNER_UI.err = _t('Enter up to 20 numeric Telegram IDs, one per line.'); ownerRender(); return; }
  OWNER_UI.busy = true; OWNER_UI.err = ''; ownerRender();
  const r = await acctApi('owner-access', { action: 'save-ids', approvedIds: ids });
  OWNER_UI.busy = false;
  if (r.ok && r.data && r.data.access) { OWNER_UI.edit = false; ownerSetAccess(r.data.access); }
  else OWNER_UI.err = (r.data && r.data.error) || _t('Approved IDs could not be saved.');
  ownerRender();
}
function ownerRender() {
  const body = $('ownerBody'); if (!body) return;
  const a = accessState();
  if (!a.owner) { body.innerHTML = `<div class="card"><p class="hint">${_t('Owner access required.')}</p></div>`; return; }
  const ids = Array.isArray(a.approvedIds) ? a.approvedIds : [];
  body.innerHTML = `<div class="card"><p class="hint">${a.approveAll ? _t('Everyone can enter the game.') : _t('Only the owner and approved Telegram IDs can enter the game.')}</p>
    <div class="owner-actions"><button class="btn primary" id="ownerToggle" type="button"${OWNER_UI.busy ? ' disabled' : ''}>${a.approveAll ? 'Approve off' : 'Approve all'}</button><button class="btn" id="ownerIds" type="button"${a.approveAll || OWNER_UI.busy ? ' disabled' : ''}>Approve ID</button></div>
    <p class="hint">${_t('{0} approved IDs saved.', ids.length)}</p>
    ${OWNER_UI.edit && !a.approveAll ? `<textarea id="ownerIdsInput" maxlength="240" placeholder="73737384\n82827272\n72727273">${esc(ids.join('\n'))}</textarea><div class="owner-actions"><button class="btn primary" id="ownerSave" type="button"${OWNER_UI.busy ? ' disabled' : ''}>Save IDs</button><button class="btn" id="ownerCancel" type="button"${OWNER_UI.busy ? ' disabled' : ''}>Cancel</button></div>` : ''}
    ${OWNER_UI.err ? `<p class="ac-err" role="alert">${esc(OWNER_UI.err)}</p>` : ''}</div>`;
  $('ownerToggle').addEventListener('click', ownerToggleAll);
  $('ownerIds').addEventListener('click', () => { OWNER_UI.edit = true; OWNER_UI.err = ''; ownerRender(); });
  if ($('ownerSave')) $('ownerSave').addEventListener('click', ownerSaveIds);
  if ($('ownerCancel')) $('ownerCancel').addEventListener('click', () => { OWNER_UI.edit = false; OWNER_UI.err = ''; ownerRender(); });
}
function ownerScreen() {
  ownerRender();
  if (accessState().owner && (!ACCT.access || !Array.isArray(ACCT.access.approvedIds))) ownerLoad();
}
function ownerInit() { ownerSync(); }
