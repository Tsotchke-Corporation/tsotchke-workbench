(async () => {
  const relaysEl = document.getElementById('relays');
  const epochEl = document.getElementById('epoch');
  try {
    const res = await fetch('https://qveil-issuer-production.up.railway.app/v1/status');
    const st = await res.json();
    const alive = st?.relays?.aliveRelays ?? 0;
    const total = st?.relays?.totalRelays ?? 0;
    const jurs = (st?.relays?.relays || []).filter((r) => r.alive).map((r) => r.jurisdiction).join('→');
    relaysEl.textContent = alive > 0 ? `${alive}/${total} (${jurs})` : `${alive}/${total}`;
    epochEl.textContent = st?.epoch || '2026-12';
  } catch (_e) {
    relaysEl.textContent = 'offline';
  }
})();
