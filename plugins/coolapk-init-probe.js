try {
  const body = JSON.parse($response.body);
  const out = [];
  const walk = (v, path) => {
    if (Array.isArray(v)) { v.forEach((x,i)=>walk(x,path+'['+i+']')); return; }
    if (v && typeof v === 'object') {
      if (v.entityId !== undefined || v.entityTemplate !== undefined) {
        out.push(path+' id='+v.entityId+' tpl='+v.entityTemplate+' title='+(v.title||''));
      }
      Object.keys(v).forEach(k=>walk(v[k], path+'.'+k));
    }
  };
  walk(body,'$');
  console.log('COOLAPK_PROBE ' + JSON.stringify(out));
  console.log('COOLAPK_PROBE_KEYS ' + JSON.stringify(Object.keys(body)) + ' dataKeys=' + JSON.stringify(body.data?Object.keys(body.data):[]));
} catch(e) { console.log('COOLAPK_PROBE_ERR ' + e); }
$done({});
