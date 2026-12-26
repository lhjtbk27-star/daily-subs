try {
  const body = JSON.parse($response.body);
  const out = [];
  const walk = (v) => {
    if (Array.isArray(v)) { v.forEach(walk); return; }
    if (v && typeof v === 'object') {
      if (v.entityId !== undefined || v.entityTemplate !== undefined) out.push(v.entityId+'/'+v.entityTemplate+'/'+(v.title||''));
      Object.keys(v).forEach(k=>walk(v[k]));
    }
  };
  walk(body);
  $notification.post('酷安init探针', '实体清单', out.join('\n'));
} catch(e) { $notification.post('酷安init探针','错误',String(e)); }
$done({});
