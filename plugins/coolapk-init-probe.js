try {
  const body = JSON.parse($response.body);
  const out = [];
  const walk = (v) => {
    if (Array.isArray(v)) { v.forEach(walk); return; }
    if (v && typeof v === 'object') {
      if (v.entityId !== undefined || v.entityTemplate !== undefined) out.push(v.entityId+':'+v.entityTemplate);
      Object.keys(v).forEach(k=>walk(v[k]));
    }
  };
  walk(body);
  const h = $response.headers || {};
  h['X-Probe-Entities'] = out.join(',');
  $done({headers: h});
} catch(e) { $done({}); }
