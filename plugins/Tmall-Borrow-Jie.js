// 天猫只删借钱卡(杰版 2026-12-26): 递归删含借钱/可借的小项, 保留红包优惠券快递
(function(){
  const body=$response&&$response.body;
  if(!body){$done({});return;}
  let obj;try{obj=JSON.parse(body);}catch(e){$done({});return;}
  let changed=false;
  const bad=/借钱|万可借/;
  const keep=/红包|优惠券|快递|全部订单/;
  const walk=v=>{
    if(Array.isArray(v)){
      const kept=v.filter(x=>{
        if(x&&typeof x==='object'){const s=JSON.stringify(x);if(s.length<800&&bad.test(s)&&!keep.test(s)){changed=true;return false;}}
        return true;});
      kept.forEach(walk);return kept;
    }
    if(v&&typeof v==='object')Object.keys(v).forEach(k=>{v[k]=walk(v[k]);});
    return v;
  };
  walk(obj);
  $done(changed?{body:JSON.stringify(obj)}:{});
})();
