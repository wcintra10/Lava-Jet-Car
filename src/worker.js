import { handlePublicApi } from './secure-booking.js';
// Cloudflare Worker: roteamento da plataforma Lava Jet Car SaaS.
// A rota raiz fica desativada; todos os paineis usam URLs exclusivas.
// O Firestore e o Firebase Authentication continuam responsaveis pela autorizacao.

const CLIENT_ROUTE = /^\/c\/([a-z0-9][a-z0-9-]{2,49})(\/agendar)?\/?$/;
const VALID_SLUG = /^[a-z0-9][a-z0-9-]{2,49}$/;

function baseHeaders() {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-Robots-Tag': 'noindex, nofollow',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy': [
      "default-src 'self'","base-uri 'none'","object-src 'none'","frame-ancestors 'none'","form-action 'self'","upgrade-insecure-requests",
      "script-src 'self' 'unsafe-inline' https://www.gstatic.com https://unpkg.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://challenges.cloudflare.com",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com","font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob: https:","connect-src 'self' https://*.googleapis.com https://*.firebaseio.com https://*.google-analytics.com https://challenges.cloudflare.com",
      "frame-src https://challenges.cloudflare.com","worker-src 'self'"
    ].join('; '),
    'Strict-Transport-Security': 'max-age=31536000',
  };
}

const FIREBASE_PROJECT='lava-jet-car';
const FIREBASE_API_KEY='AIzaSyBEYwiRRnauLt3HZ3luv-R5S0pmbLBZX9g';
async function isBookingPlanActive(slug) {
  // Apenas saas_publicos/{slug}, onde as Rules permitem GET anônimo.
  const path=`https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT}/databases/(default)/documents/saas_publicos/${encodeURIComponent(slug)}?key=${FIREBASE_API_KEY}`;
  const response=await fetch(path,{headers:{Accept:'application/json'}});
  if(!response.ok)return false; // falha fechada
  const doc=await response.json();
  return ['ativo','teste'].includes(doc.fields?.status?.stringValue) && doc.fields?.agendaOnline?.booleanValue===true;
}
function planDisabledPage() {
  return new Response('<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Agendamento indisponível</title><body style="background:#0a1321;color:#eaf5ff;font:16px system-ui;display:grid;place-items:center;min-height:100vh"><main style="padding:35px;text-align:center;max-width:520px"><h1>Agendamento indisponível</h1><p>Este estabelecimento não possui agendamento online habilitado no plano ou a assinatura está inativa.</p><p>Contate o estabelecimento para mais informações.</p></main></body></html>',{status:403,headers:{...baseHeaders(),'Content-Type':'text/html;charset=utf-8','Cache-Control':'no-store'}});
}
function disabledPage() {
  const html = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lava Jet Car - Acesso por link</title><meta name="robots" content="noindex,nofollow">
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#070b14;color:#e7f7ff;font-family:system-ui,Arial,sans-serif;padding:24px}
section{width:100%;max-width:520px;padding:44px 38px;text-align:center;border:1px solid #29364a;border-radius:24px;background:#111927;box-shadow:0 25px 70px #0007}
.brand{display:inline-flex;align-items:center;gap:9px;font-size:11px;letter-spacing:3px;font-weight:800;color:#5ddde7}
h1{font-size:clamp(26px,5vw,37px);line-height:1.17;letter-spacing:-1.5px;margin:22px 0 15px}p{color:#a5b3c7;line-height:1.7;margin:0}small{display:block;margin-top:24px;color:#7c91a9}
</style></head><body><section><div class="brand">LAVA JET CAR <span style="color:#90a1b5">|</span> SAAS</div>
<h1>Acesso direto indisponível</h1><p>Esta página inicial não é utilizada para acessar o sistema.<br>Utilize o link exclusivo fornecido pela sua empresa.</p>
<small>Se não possui o link, solicite-o ao administrador do estabelecimento.</small></section></body></html>`;
  return new Response(html, {
    status: 404,
    headers: {
      ...baseHeaders(),
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function redirectTo(origin, path) {
  return new Response(null, {
    status: 302,
    headers: { ...baseHeaders(), Location: new URL(path, origin).toString(), 'Cache-Control': 'no-store' },
  });
}

async function serveHtml(request, env, assetPath) {
  if (!env.ASSETS || typeof env.ASSETS.fetch !== 'function') {
    return new Response('Erro na configuracao dos arquivos estaticos.', { status: 503 });
  }
  const assetUrl = new URL(assetPath, request.url);
  // html_handling=none evita redirecionamento de /index.html para /.
  const asset = await env.ASSETS.fetch(new Request(assetUrl, { method: request.method }));
  if (!asset.ok) {
    return new Response('Pagina indisponivel. Confira a pasta public no deploy.', {
      status: 503,
      headers: { ...baseHeaders(), 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }
  const headers = new Headers(asset.headers);
  Object.entries(baseHeaders()).forEach(([key, value]) => headers.set(key, value));
  headers.set('Cache-Control', 'no-store');
  return new Response(asset.body, { status: asset.status, headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const bookingApi = await handlePublicApi(request, env);
    if (bookingApi) return bookingApi;
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return new Response('Metodo nao permitido', { status: 405, headers: { ...baseHeaders(), Allow: 'GET, HEAD' } });
    }

    // Compatibilidade com links usados em versoes anteriores.
    if (path === '/' || path === '/index.html') {
      const oldSlug = (url.searchParams.get('tenant') || '').toLowerCase();
      if (VALID_SLUG.test(oldSlug)) {
        return redirectTo(url.origin, `/c/${oldSlug}${url.searchParams.get('agendar') === '1' ? '/agendar' : ''}`);
      }
      return disabledPage();
    }

    if (path === '/master' || path === '/master/') {
      if (path === '/master/') return redirectTo(url.origin, '/master');
      return serveHtml(request, env, '/masterlav.html');
    }
    if (path === '/masterlav.html' || path === '/masterlav' || path === '/masterlav/') {
      return redirectTo(url.origin, '/master');
    }

    // Instalacao PWA: manifest e service worker exclusivos para cada cliente.
    // Recursos do login nunca sao guardados no cache do aparelho.
    const pwaRoute=path.match(/^\/c\/([a-z0-9][a-z0-9-]{2,49})\/(manifest\.webmanifest|sw\.js)$/);
    if(pwaRoute){
      const slug=pwaRoute[1];
      if(pwaRoute[2]==='manifest.webmanifest'){
        const manifest={
          id:`/c/${slug}/`,name:`Lava Jet Car - ${slug}`,short_name:'Lava Jet Car',
          description:'Gestao do estabelecimento - acesso autorizado',
          start_url:`/c/${slug}/`,scope:`/c/${slug}/`,
          display:'standalone',background_color:'#070a11',theme_color:'#06b6d4',
          icons:[
            {src:'/static/icon-192.png',sizes:'192x192',type:'image/png',purpose:'any maskable'},
            {src:'/static/icon-512.png',sizes:'512x512',type:'image/png',purpose:'any maskable'}
          ]
        };
        return new Response(JSON.stringify(manifest),{headers:{...baseHeaders(),'Content-Type':'application/manifest+json; charset=utf-8','Cache-Control':'public, max-age=300'}});
      }
      const sw=`self.addEventListener('install',event=>{self.skipWaiting()});self.addEventListener('activate',event=>{event.waitUntil(self.clients.claim())});self.addEventListener('fetch',event=>{if(event.request.method==='GET')event.respondWith(fetch(event.request))});`;
      return new Response(sw,{headers:{...baseHeaders(),'Content-Type':'application/javascript; charset=utf-8','Cache-Control':'no-store','Service-Worker-Allowed':`/c/${slug}/`}});
    }

    const client = path.match(CLIENT_ROUTE);
    if (client) {
      const slug = client[1];
      const booking = Boolean(client[2]) || url.searchParams.get('agendar') === '1';
      const canonical = `/c/${slug}${booking ? '/agendar' : ''}`;
      if ((path !== canonical && (booking || path !== canonical+'/')) || url.searchParams.has('tenant') || url.searchParams.has('agendar')) {
        return redirectTo(url.origin, canonical);
      }
      if(!booking && path===canonical)return redirectTo(url.origin,canonical+'/');
      if(booking){try{if(!(await isBookingPlanActive(slug)))return planDisabledPage()}catch(e){console.error('Falha ao conferir plano',e);return planDisabledPage()}}
      return serveHtml(request, env, '/index.html');
    }

    // Apenas recursos publicos explicitamente colocados em /public/static/.
    if (path.startsWith('/static/')) {
      const asset = await env.ASSETS.fetch(request);
      const headers = new Headers(asset.headers);
      Object.entries(baseHeaders()).forEach(([key, value]) => headers.set(key, value));
      return new Response(asset.body, { status: asset.status, headers });
    }

    return disabledPage();
  },
};
