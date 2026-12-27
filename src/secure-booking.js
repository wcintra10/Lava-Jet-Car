// Servidor de agendamento publico (Cloudflare Workers). Nenhuma credencial no navegador.
// Configure FIREBASE_SERVICE_ACCOUNT_JSON e TURNSTILE_SECRET_KEY como SECRETS.
// TURNSTILE_SITE_KEY e variavel publica. Falha fechada se ausentes.
const PROJECT = 'lava-jet-car';
const ROOT = `projects/${PROJECT}/databases/(default)/documents`;
const API = `https://firestore.googleapis.com/v1/${ROOT}`;
let oauthCache = null;
const enc = new TextEncoder();
// Mitigação de baixo custo por IP/isolate. NÃO é limite global distribuído:
// para proteção completa aplique também Rate Limiting/WAF no Cloudflare.
const requestBuckets=new Map();
let bucketCleanupAt=0;
function exceedsLocalRate(request,operation){
  const ip=request.headers.get('CF-Connecting-IP');
  if(!ip)return false;
  const now=Date.now();
  if(now-bucketCleanupAt>120000){
    for(const [key,v] of requestBuckets)if(now-v.started>600000)requestBuckets.delete(key);
    bucketCleanupAt=now;
  }
  const write=operation==='book';
  const period=write?600000:60000,max=write?10:60,key=(write?'W:':'R:')+ip;
  const b=requestBuckets.get(key);
  if(!b||now-b.started>=period){requestBuckets.set(key,{started:now,count:1});return false;}
  b.count++;return b.count>max;
}
const isValidSlug = s => /^[a-z0-9][a-z0-9-]{2,49}$/.test(s || '');
const b64url = data => btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const plainB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
function fail(status,code,message){return new Response(JSON.stringify({ok:false,code,message}),{status,headers:{'Content-Type':'application/json;charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});}
function ok(body){return new Response(JSON.stringify(body),{headers:{'Content-Type':'application/json;charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});}
function configured(env){return !!(env.FIREBASE_SERVICE_ACCOUNT_JSON && env.TURNSTILE_SECRET_KEY && env.TURNSTILE_SITE_KEY);}
async function bearer(env){
  if(oauthCache && oauthCache.expiry > Date.now()+60000)return oauthCache.token;
  const key=JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  if(key.project_id!==PROJECT || !key.client_email || !key.private_key)throw Error('Credencial de projeto inválida');
  const raw=key.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,'');
  const imported=await crypto.subtle.importKey('pkcs8',plainB64(raw),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  const now=Math.floor(Date.now()/1000);
  const jwtHead=b64url(enc.encode(JSON.stringify({alg:'RS256',typ:'JWT'})));
  const jwtBody=b64url(enc.encode(JSON.stringify({iss:key.client_email,scope:'https://www.googleapis.com/auth/datastore',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+3600})));
  const input=jwtHead+'.'+jwtBody;
  const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',imported,enc.encode(input));
  const response=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion:input+'.'+b64url(sig)})});
  if(!response.ok)throw Error('Falha na autenticação segura do banco');
  const data=await response.json();
  if(!data.access_token)throw Error('Token do banco não recebido');
  oauthCache={token:data.access_token,expiry:Date.now()+Math.min(3300,Number(data.expires_in)||3300)*1000};
  return oauthCache.token;
}
async function fsFetch(url,token,opts={}){
  const r=await fetch(url,{...opts,headers:{Authorization:`Bearer ${token}`,Accept:'application/json',...(opts.headers||{})}});
  if(r.status===404)return null;
  const data=await r.json().catch(()=>({}));
  if(!r.ok){const err=new Error(data?.error?.message||`Firestore: ${r.status}`);err.status=r.status;throw err;}
  return data;
}
function unwrap(v){if(!v||typeof v!=='object')return null;
  if('stringValue' in v)return v.stringValue;
  if('booleanValue' in v)return v.booleanValue;
  if('integerValue' in v)return Number(v.integerValue);
  if('doubleValue' in v)return Number(v.doubleValue);
  if('timestampValue' in v)return v.timestampValue;
  if('nullValue' in v)return null;
  if('arrayValue' in v)return (v.arrayValue.values||[]).map(unwrap);
  if('mapValue' in v)return Object.fromEntries(Object.entries(v.mapValue.fields||{}).map(([k,x])=>[k,unwrap(x)]));
  return null;
}
function unpack(doc){return doc ? Object.fromEntries(Object.entries(doc.fields||{}).map(([k,v])=>[k,unwrap(v)])) : null;}
function wrap(v){if(v===null||v===undefined)return {nullValue:null}; if(typeof v==='string')return {stringValue:v}; if(typeof v==='boolean')return {booleanValue:v}; if(typeof v==='number')return Number.isInteger(v)?{integerValue:String(v)}:{doubleValue:v}; if(Array.isArray(v))return {arrayValue:{values:v.map(wrap)}};if(typeof v==='object')return {mapValue:{fields:encodeFields(v)}};throw Error('Tipo de campo inválido');}
function encodeFields(v){return Object.fromEntries(Object.entries(v).map(([k,x])=>[k,wrap(x)]));}
function durl(path){return `${API}/${path}`;}
async function docGet(path,token){return fsFetch(durl(path),token);}
async function dayOccupancies(tenant,date,token){
  const query={structuredQuery:{from:[{collectionId:'ocupacao'}],where:{fieldFilter:{field:{fieldPath:'data'},op:'EQUAL',value:{stringValue:date}}},limit:301}};
  const rows=await fsFetch(`https://firestore.googleapis.com/v1/${ROOT}/lavajetcar_tenants/${tenant}:runQuery`,token,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(query)});
  const docs=(Array.isArray(rows)?rows:[]).filter(x=>x.document).map(x=>unpack(x.document));
  if(docs.length>300)throw Error('Quantidade diária excedida; atendimento temporariamente indisponível');
  return docs;
}
const dayOfWeek = date=>new Date(date+'T12:00:00Z').getUTCDay();
function todayLocal(timeZone='America/Cuiaba'){
  return new Intl.DateTimeFormat('en-CA',{timeZone,year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
}
function validateSlot(date,time,config){
  if(!/^\d{4}-\d{2}-\d{2}$/.test(date||'')||!/^([01]\d|2[0-3]):[0-5]\d$/.test(time||''))return 'Data ou horário inválido';
  if(new Date(date+'T12:00:00Z').toISOString().slice(0,10)!==date)return 'Data inválida';
  const today=todayLocal();const daysDiff=(Date.parse(date+'T00:00:00Z')-Date.parse(today+'T00:00:00Z'))/86400000;
  if(daysDiff<0||daysDiff>30)return 'Escolha uma data entre hoje e os próximos 30 dias';
  if(!Array.isArray(config?.horarios)||!config.horarios.includes(time)||!Array.isArray(config?.diasSemana)||!config.diasSemana.includes(dayOfWeek(date)))return 'Horário não disponível';
  if(date===today){const clock=new Intl.DateTimeFormat('pt-BR',{timeZone:'America/Cuiaba',hour:'2-digit',minute:'2-digit',hour12:false}).format(new Date());if(time<=clock)return 'Horário já encerrado';}
  return null;
}
function planActive(tenant,publicInfo){return ['ativo','teste'].includes(publicInfo?.status) && publicInfo.agendaOnline===true && ['ativo','teste'].includes(tenant?.status) && tenant?.recursos?.agendaOnline===true;}
async function common(tenant,env){
  const token=await bearer(env);
  const [pub,company,config]=await Promise.all([docGet(`saas_publicos/${tenant}`,token),docGet(`lavajetcar_tenants/${tenant}`,token),docGet(`lavajetcar_tenants/${tenant}/configAgendamento/geral`,token)]);
  const plan=unpack(company),info=unpack(pub),settings=unpack(config);
  if(!planActive(plan,info)||settings?.ativo===false)throw Object.assign(new Error('Agendamento indisponível para este estabelecimento'),{status:403});
  return {token,config:settings||{},tenant:plan};
}
async function turnstileVerified(req,env,token){
  const params=new URLSearchParams({secret:env.TURNSTILE_SECRET_KEY,response:token,remoteip:req.headers.get('CF-Connecting-IP')||''});
  const res=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:params});
  if(!res.ok)return false;const data=await res.json();
  return data.success===true && data.action==='booking' && data.hostname===new URL(req.url).hostname;
}
function tidy(v,max){return String(v??'').trim().slice(0,max+1);}
function checkCustomer(body){
  const cliente=tidy(body.cliente,120),telefone=tidy(body.telefone,25),placa=tidy(body.placa,15).toUpperCase(),veiculo=tidy(body.veiculo,100),observacao=tidy(body.observacao,500),servicoId=tidy(body.servicoId,140),data=tidy(body.data,10),horario=tidy(body.horario,5);
  if(cliente.length<2||cliente.length>120||!/^[0-9+()\s-]{10,25}$/.test(telefone)||placa.length<3||placa.length>15||veiculo.length<2||veiculo.length>100||observacao.length>500||!/^[a-zA-Z0-9_-]{1,140}$/.test(servicoId))throw Object.assign(new Error('Revise nome, telefone, placa, veículo e serviço'),{status:400});
  return {cliente,telefone,placa,veiculo,observacao,servicoId,data,horario};
}
function activeCount(occupancies,time){return occupancies.filter(b=>b.horario===time&&b.status!=='Cancelado').length;}
async function availability(tenant,date,env){
  const {token,config}=await common(tenant,env);
  if(!/^\d{4}-\d{2}-\d{2}$/.test(date||'')||date<todayLocal()|| (Date.parse(date)-Date.parse(todayLocal()))/86400000>30) return fail(400,'invalid-date','Escolha uma data nos próximos 30 dias');
  const rows=await dayOccupancies(tenant,date,token);
  return ok({date,ocupacao:rows.map(x=>({data:x.data,horario:x.horario,status:x.status})),capacidade:Math.max(1,Math.min(10,Number(config.vagasPorHorario)||1))});
}
async function createBooking(request,tenant,env){
  const origin=request.headers.get('Origin');if(origin!==new URL(request.url).origin)return fail(403,'origin','Origem não permitida');
  const header=request.headers.get('Content-Type')||'';if(!header.includes('application/json'))return fail(415,'content-type','Envie JSON');
  if(Number(request.headers.get('Content-Length')||0)>6144)return fail(413,'too-large','Solicitação muito grande');
  const raw=await request.text();if(raw.length>6144)return fail(413,'too-large','Solicitação muito grande');
  let body;try{body=JSON.parse(raw)}catch{return fail(400,'bad-json','Dados inválidos')}
  if(!body||typeof body!=='object')return fail(400,'bad-json','Dados inválidos');
  const challenge=String(body.turnstileToken||'');if(!challenge||challenge.length>2048||!(await turnstileVerified(request,env,challenge)))return fail(403,'challenge','Verificação de segurança inválida ou expirada. Atualize a página.');
  let input;try{input=checkCustomer(body)}catch(e){return fail(e.status||400,'validation',e.message)}
  const {token,config}=await common(tenant,env);
  const slotError=validateSlot(input.data,input.horario,config);if(slotError)return fail(400,'slot',slotError);
  const serviceDoc=await docGet(`lavajetcar_tenants/${tenant}/servicos/${input.servicoId}`,token);
  if(!serviceDoc)return fail(400,'service','Serviço não encontrado');
  const service=unpack(serviceDoc);
  if(!service?.nome||!Number.isFinite(Number(service.preco))||Number(service.preco)<0)return fail(400,'service','Serviço não disponível');
  const max=Math.max(1,Math.min(10,Number(config.vagasPorHorario)||1));
  const slotId=`${input.data}_${input.horario.replace(':','-')}`;
  const pathSlot=`lavajetcar_tenants/${tenant}/reservasHorario/${slotId}`;
  for(let n=0;n<3;n++){
    const [taken,slotSnap]=await Promise.all([dayOccupancies(tenant,input.data,token),docGet(pathSlot,token)]);
    const count=activeCount(taken,input.horario);
    if(count>=max)return fail(409,'full','Horário preenchido. Escolha outro.');
    const previous=unpack(slotSnap);
    // A precondicao de versao serializa solicitacoes concorrentes no mesmo horario.
    const bookingId=crypto.randomUUID().replace(/-/g,'');
    const createdAt=new Date().toISOString();
    const booking={...input,slotKey:slotId,servicoNome:String(service.nome).slice(0,120),valor:Number(service.preco),tempoEstimado:String(service.tempo||'45 min').slice(0,60),status:'Agendado',origem:'Link Público',createdAt};
    const occupancy={data:input.data,horario:input.horario,status:'Agendado',createdAt};
    // O agendamento público também entra na auditoria da empresa.
    // Este registro é escrito pelo servidor confiável na mesma operação atômica.
    const audit={uid:'agendamento-publico',email:'',nome:'Cliente pelo agendamento online',
      acao:'criar',colecao:'agendamentos',registro:bookingId,antes:null,
      depois:{cliente:booking.cliente,placa:booking.placa,servicoNome:booking.servicoNome,valor:booking.valor,data:booking.data,horario:booking.horario},
      criadoEm:createdAt};
    const changes=[
      {update:{name:`${ROOT}/lavajetcar_tenants/${tenant}/agendamentos/${bookingId}`,fields:encodeFields(booking)},currentDocument:{exists:false}},
      {update:{name:`${ROOT}/lavajetcar_tenants/${tenant}/ocupacao/${bookingId}`,fields:encodeFields(occupancy)},currentDocument:{exists:false}},
      {update:{name:`${ROOT}/${pathSlot}`,fields:encodeFields({count:count+1,data:input.data,horario:input.horario,lastBookingId:bookingId,updatedAt:createdAt})},currentDocument:slotSnap?{updateTime:slotSnap.updateTime}:{exists:false}},
      {update:{name:`${ROOT}/lavajetcar_tenants/${tenant}/auditoria/publico_agendamento_${bookingId}`,fields:encodeFields(audit)},currentDocument:{exists:false}}
    ];
    try{
      await fsFetch(`https://firestore.googleapis.com/v1/${ROOT}:commit`,token,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({writes:changes})});
      return ok({ok:true,id:bookingId,booking:{...booking,servicoId:input.servicoId}});
    }catch(e){if(n===2||![409,400,412].includes(e.status))throw e;}
  }
  return fail(409,'conflict','Outro cliente reservou o horário. Atualize a página.');
}
export async function handlePublicApi(request,env){
  const u=new URL(request.url);
  const m=u.pathname.match(/^\/api\/public\/([a-z0-9][a-z0-9-]{2,49})\/(config|availability|book)$/);
  if(!m)return null;
  const [_,tenant,operation]=m;
  if(!isValidSlug(tenant))return fail(400,'tenant','Empresa inválida');
  if(exceedsLocalRate(request,operation))return fail(429,'rate-limit','Muitas tentativas. Aguarde antes de tentar novamente.');
  if(!configured(env))return fail(503,'not-configured','Agendamento online temporariamente indisponível. Contate o estabelecimento.');
  if((operation==='book'&&request.method!=='POST')||(operation!=='book'&&!['GET','HEAD'].includes(request.method)))return fail(405,'method','Método não permitido');
  try{
    if(operation==='config'){await common(tenant,env);return ok({ok:true,siteKey:env.TURNSTILE_SITE_KEY,version:'secure-v1'});}
    if(operation==='availability')return await availability(tenant,u.searchParams.get('date')||'',env);
    return await createBooking(request,tenant,env);
  }catch(e){console.error('Public booking backend:',e.status||'internal');return fail(e.status===403?403:503,'temporarily-unavailable','Agendamento temporariamente indisponível. Tente novamente ou contate o estabelecimento.');}
}
